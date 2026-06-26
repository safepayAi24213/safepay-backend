"""Sessions / login-history / trusted-device endpoints (mounted under /auth)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user
from app.database import get_db
from app.models.audit_log import AuditAction
from app.models.user import User
from app.services.audit import log_audit
from app.schemas.security import (
    LoginEventDTO,
    LoginEventListResponse,
    RegisterDeviceRequest,
    SessionDTO,
    SessionListResponse,
    TrustedDeviceDTO,
    TrustedDeviceListResponse,
)
from app.services.sessions import (
    list_login_events,
    list_sessions,
    list_trusted_devices,
    revoke_session,
    revoke_trusted_device,
    upsert_trusted_device,
)

router = APIRouter()


@router.get(
    "/sessions",
    response_model=SessionListResponse,
    summary="List my active and revoked auth sessions",
)
def my_sessions(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> SessionListResponse:
    rows = list_sessions(db, user)
    return SessionListResponse(items=[SessionDTO.model_validate(r) for r in rows])


@router.delete(
    "/sessions/{session_id}",
    response_model=SessionDTO,
    summary="Revoke a session (sign it out)",
)
def revoke(
    session_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> SessionDTO:
    s = revoke_session(db, user, session_id)
    if not s:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    log_audit(
        db,
        request=request,
        actor=user,
        action=AuditAction.SESSION_REVOKED,
        entity_type="session",
        entity_id=session_id,
        extra={"device_name": s.device_name, "platform": s.platform},
    )
    db.commit()
    return SessionDTO.model_validate(s)


@router.get(
    "/login-history",
    response_model=LoginEventListResponse,
    summary="Recent login events for the current user",
)
def login_history(
    limit: int = 50,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> LoginEventListResponse:
    rows = list_login_events(db, user, limit=limit)
    return LoginEventListResponse(items=[LoginEventDTO.model_validate(r) for r in rows])


@router.get(
    "/devices",
    response_model=TrustedDeviceListResponse,
    summary="List devices the user has marked trusted",
)
def my_devices(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> TrustedDeviceListResponse:
    rows = list_trusted_devices(db, user)
    return TrustedDeviceListResponse(items=[TrustedDeviceDTO.model_validate(r) for r in rows])


@router.post(
    "/devices",
    response_model=TrustedDeviceDTO,
    status_code=status.HTTP_201_CREATED,
    summary="Register/upsert a trusted device for the current user",
)
def register_device(
    payload: RegisterDeviceRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> TrustedDeviceDTO:
    device = upsert_trusted_device(
        db,
        user=user,
        device_id=payload.device_id,
        device_name=payload.device_name,
        platform=payload.platform,
        model=payload.model,
        is_current=True,
    )
    return TrustedDeviceDTO.model_validate(device)


@router.delete(
    "/devices/{device_pk}",
    response_model=TrustedDeviceDTO,
    summary="Revoke trust for a device",
)
def revoke_device(
    device_pk: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> TrustedDeviceDTO:
    d = revoke_trusted_device(db, user, device_pk)
    if not d:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    return TrustedDeviceDTO.model_validate(d)
