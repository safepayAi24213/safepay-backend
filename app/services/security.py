"""Password hashing + JWT issuing / decoding."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from jose import JWTError, jwt
from passlib.context import CryptContext

from app.config import settings
from app.models.user import UserRole

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


# ─── Passwords ───────────────────────────────────────────────────────────

def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


# ─── JWT ─────────────────────────────────────────────────────────────────

def create_access_token(
    *,
    subject: str,
    role: UserRole,
    expires_in_minutes: int | None = None,
    mfa: bool = False,
) -> tuple[str, int]:
    """Issue a JWT signed with HS256.

    The `mfa` claim is True only after the user has completed TOTP verification
    for the current session. Admin/analyst endpoints require it; mobile users
    (role=user) ignore it.

    Returns (token, expires_in_seconds).
    """
    minutes = expires_in_minutes or settings.jwt_access_token_expire_minutes
    expire_at = datetime.now(timezone.utc) + timedelta(minutes=minutes)
    # `role` may arrive as a UserRole enum or a plain string (users.role is
    # stored as a string), so normalise either way.
    role_str = role.value if isinstance(role, UserRole) else str(role)
    payload: dict[str, Any] = {
        "sub": subject,
        "role": role_str,
        "exp": int(expire_at.timestamp()),
        "mfa": mfa,
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    return token, minutes * 60


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode + verify a JWT. Raises JWTError on failure (let caller translate to 401)."""
    return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])


__all__ = [
    "JWTError",
    "create_access_token",
    "decode_access_token",
    "hash_password",
    "verify_password",
]
