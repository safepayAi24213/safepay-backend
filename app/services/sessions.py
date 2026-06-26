"""Session + login-event + trusted-device helpers."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models.login_event import LoginEvent, LoginStatus
from app.models.session import AuthSession
from app.models.trusted_device import TrustedDevice
from app.models.user import User


def record_login_event(
    db: Session,
    *,
    user: Optional[User],
    email_attempted: Optional[str],
    status: LoginStatus,
    device_id: Optional[str] = None,
    device_name: Optional[str] = None,
    platform: Optional[str] = None,
    ip_address: Optional[str] = None,
    location: Optional[str] = None,
    reason: Optional[str] = None,
) -> LoginEvent:
    event = LoginEvent(
        user_id=user.id if user else None,
        email_attempted=email_attempted,
        status=status,
        device_id=device_id,
        device_name=device_name,
        platform=platform,
        ip_address=ip_address,
        location=location,
        reason=reason,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event


def open_session(
    db: Session,
    *,
    user: User,
    device_id: Optional[str] = None,
    device_name: Optional[str] = None,
    platform: Optional[str] = None,
    ip_address: Optional[str] = None,
    location: Optional[str] = None,
) -> AuthSession:
    # Mark every other live session for this user as not-current.
    db.execute(
        update(AuthSession)
        .where(AuthSession.user_id == user.id)
        .where(AuthSession.revoked_at.is_(None))
        .values(is_current=False)
    )
    session = AuthSession(
        user_id=user.id,
        device_id=device_id,
        device_name=device_name,
        platform=platform,
        ip_address=ip_address,
        location=location,
        is_current=True,
    )
    db.add(session)
    db.commit()
    db.refresh(session)
    return session


def list_sessions(db: Session, user: User) -> list[AuthSession]:
    rows = db.execute(
        select(AuthSession)
        .where(AuthSession.user_id == user.id)
        .order_by(AuthSession.created_at.desc())
    ).scalars().all()
    return list(rows)


def revoke_session(db: Session, user: User, session_id: str) -> Optional[AuthSession]:
    session = db.execute(
        select(AuthSession)
        .where(AuthSession.user_id == user.id)
        .where(AuthSession.id == session_id)
    ).scalars().first()
    if not session:
        return None
    session.revoked_at = datetime.now(timezone.utc)
    session.is_current = False
    db.commit()
    db.refresh(session)
    return session


def list_login_events(db: Session, user: User, limit: int = 50) -> list[LoginEvent]:
    rows = db.execute(
        select(LoginEvent)
        .where(LoginEvent.user_id == user.id)
        .order_by(LoginEvent.created_at.desc())
        .limit(limit)
    ).scalars().all()
    return list(rows)


def upsert_trusted_device(
    db: Session,
    *,
    user: User,
    device_id: str,
    device_name: str,
    platform: Optional[str] = None,
    model: Optional[str] = None,
    is_current: bool = False,
) -> TrustedDevice:
    existing = db.execute(
        select(TrustedDevice)
        .where(TrustedDevice.user_id == user.id)
        .where(TrustedDevice.device_id == device_id)
    ).scalars().first()
    if existing:
        existing.device_name = device_name
        existing.platform = platform
        existing.model = model
        existing.revoked_at = None
        if is_current:
            db.execute(
                update(TrustedDevice)
                .where(TrustedDevice.user_id == user.id)
                .values(is_current=False)
            )
            existing.is_current = True
        db.commit()
        db.refresh(existing)
        return existing

    if is_current:
        db.execute(
            update(TrustedDevice)
            .where(TrustedDevice.user_id == user.id)
            .values(is_current=False)
        )
    device = TrustedDevice(
        user_id=user.id,
        device_id=device_id,
        device_name=device_name,
        platform=platform,
        model=model,
        is_current=is_current,
    )
    db.add(device)
    db.commit()
    db.refresh(device)
    return device


def list_trusted_devices(db: Session, user: User) -> list[TrustedDevice]:
    rows = db.execute(
        select(TrustedDevice)
        .where(TrustedDevice.user_id == user.id)
        .order_by(TrustedDevice.last_used_at.desc())
    ).scalars().all()
    return list(rows)


def revoke_trusted_device(db: Session, user: User, device_pk: str) -> Optional[TrustedDevice]:
    device = db.execute(
        select(TrustedDevice)
        .where(TrustedDevice.user_id == user.id)
        .where(TrustedDevice.id == device_pk)
    ).scalars().first()
    if not device:
        return None
    device.revoked_at = datetime.now(timezone.utc)
    device.is_current = False
    db.commit()
    db.refresh(device)
    return device
