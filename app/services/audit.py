"""Audit log writer.

Every privileged web action calls `log()` to record provenance. The helper
swallows write failures (logs them) so an audit-write outage never blocks
the underlying request — but in practice every failure here is a P1 we'd
want to know about.

Usage from a router::

    from app.services.audit import log_audit
    from app.models.audit_log import AuditAction

    log_audit(
        db,
        request=request,
        actor=current_user,
        action=AuditAction.USER_ROLE_CHANGED,
        entity_type="user",
        entity_id=target.id,
        before={"role": old_role.value},
        after={"role": new_role.value},
    )
"""

from __future__ import annotations

import logging
from typing import Any, Mapping, Optional

from fastapi import Request
from sqlalchemy.orm import Session

from app.models.audit_log import AuditAction, AuditLog
from app.models.user import User

_log = logging.getLogger("safepay.audit")


def _client_ip(request: Optional[Request]) -> Optional[str]:
    if request is None:
        return None
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else None


def _user_agent(request: Optional[Request]) -> Optional[str]:
    if request is None:
        return None
    ua = request.headers.get("user-agent")
    return ua[:1024] if ua else None


def _coerce(value: Any) -> Any:
    """JSON-safe coercion for snapshots — handles Decimal, datetime, enums."""
    if value is None:
        return None
    if isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, Mapping):
        return {str(k): _coerce(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_coerce(v) for v in value]
    # datetime, Decimal, Enum — all have a sensible str() representation
    return str(value)


def log_audit(
    db: Session,
    *,
    request: Optional[Request] = None,
    actor: Optional[User] = None,
    action: AuditAction,
    entity_type: Optional[str] = None,
    entity_id: Optional[str] = None,
    before: Optional[Mapping[str, Any]] = None,
    after: Optional[Mapping[str, Any]] = None,
    extra: Optional[Mapping[str, Any]] = None,
) -> Optional[AuditLog]:
    """Persist an audit-log row. Never raises — returns None on failure."""
    try:
        row = AuditLog(
            actor_user_id=actor.id if actor else None,
            actor_email=actor.email if actor else None,
            actor_role=actor.role.value if actor and actor.role and hasattr(actor.role, "value") else (str(actor.role) if actor and actor.role else None),
            action=action,
            entity_type=entity_type,
            entity_id=str(entity_id) if entity_id is not None else None,
            before=_coerce(before) if before is not None else None,
            after=_coerce(after) if after is not None else None,
            extra=_coerce(extra) if extra is not None else None,
            ip_address=_client_ip(request),
            user_agent=_user_agent(request),
        )
        db.add(row)
        db.flush()  # surface DB errors here, not on the outer commit
        return row
    except Exception as exc:
        _log.error("audit write failed: %s action=%s entity=%s/%s", exc, action, entity_type, entity_id)
        # Roll back the audit-row insert without affecting the parent transaction.
        # SQLAlchemy will mark the session as dirty; rollback() on the session is
        # too aggressive. Best-effort: clear pending state for this object.
        try:
            db.expunge(row)  # type: ignore[arg-type]
        except Exception:
            pass
        return None
