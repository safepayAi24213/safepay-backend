"""FastAPI dependencies for authenticated routes + role checks."""

from __future__ import annotations

from typing import Any

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import User, UserRole, RegistrationStatus, role_value
from app.services.security import JWTError, decode_access_token

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")


def _decode_token(token: str) -> dict[str, Any]:
    credentials_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        return decode_access_token(token)
    except JWTError:
        raise credentials_exc


def _load_user(db: Session, payload: dict[str, Any]) -> User:
    credentials_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    user_id = payload.get("sub")
    if not user_id:
        raise credentials_exc

    user = db.get(User, user_id)
    if not user:
        raise credentials_exc
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="User account is disabled"
        )
    return user


def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    payload = _decode_token(token)
    return _load_user(db, payload)


def get_current_approved_user(
    user: User = Depends(get_current_user),
) -> User:
    # Allow non-mobile user roles (staff) to bypass the approval check,
    # as staff are manually created by admins.
    if user.role != UserRole.USER.value:
        return user

    if user.registration_status != RegistrationStatus.approved:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "REGISTRATION_NOT_APPROVED",
                "status": user.registration_status.value,
                "rejection_reason": user.rejection_reason,
            },
        )
    return user


def get_current_user_with_payload(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> tuple[User, dict[str, Any]]:
    """Same as get_current_user but also returns the raw JWT payload (so callers
    can inspect claims like `mfa`)."""
    payload = _decode_token(token)
    return _load_user(db, payload), payload


def require_role(*allowed: UserRole):
    """Dependency factory: require the authenticated user to have one of these roles.

    For ADMIN / ANALYST roles, this *also* requires the JWT to carry mfa=True.
    Mobile USER role bypasses the MFA check (mobile uses its own PIN flow).
    """
    allowed_values = {r.value for r in allowed}
    web_roles = {UserRole.ADMIN.value, UserRole.ANALYST.value, UserRole.COMPLIANCE.value} & allowed_values

    def _checker(
        bundle: tuple[User, dict[str, Any]] = Depends(get_current_user_with_payload),
    ) -> User:
        user, payload = bundle
        rv = role_value(user.role)
        if rv not in allowed_values:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role for this resource",
            )
        # If the route is gated on a web role, the caller's token must have
        # completed TOTP. Mobile-only routes (USER) skip this check.
        if rv in web_roles and not bool(payload.get("mfa")):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Multi-factor verification required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return user

    return _checker
