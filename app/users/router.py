"""User-scoped read endpoints (wallets, profile, etc.)."""

from __future__ import annotations

import io
from datetime import datetime, timezone
from decimal import Decimal

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user, get_current_approved_user
from app.database import get_db
from app.models.notification_preference import NotificationPreference
from app.models.user import User
from app.schemas.user import ProfileUpdateRequest, UserResponse, to_user_response
from app.schemas.wallet import WalletDTO, WalletListResponse
from app.services.wallets import list_wallets
from app.storage import AVATAR_DIR

router = APIRouter()

ALLOWED_IMAGE_TYPES = {"image/jpeg", "image/jpg", "image/png", "image/webp"}
MAX_AVATAR_BYTES = 5 * 1024 * 1024  # 5 MB
AVATAR_SIZE = 512  # square output, px


def _save_square_jpeg(raw: bytes, dest) -> None:
    """Center-crop to a square and resize to a small JPEG for consistent avatars."""
    from PIL import Image

    img = Image.open(io.BytesIO(raw)).convert("RGB")
    w, h = img.size
    side = min(w, h)
    left = (w - side) // 2
    top = (h - side) // 2
    img = img.crop((left, top, left + side, top + side)).resize(
        (AVATAR_SIZE, AVATAR_SIZE), Image.LANCZOS
    )
    AVATAR_DIR.mkdir(parents=True, exist_ok=True)
    img.save(dest, "JPEG", quality=85)


@router.get("/health")
def health() -> dict[str, str]:
    return {"module": "users", "status": "ok"}


@router.post(
    "/me/avatar",
    response_model=UserResponse,
    summary="Upload / replace the current user's profile picture",
)
async def upload_avatar(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> UserResponse:
    if file.content_type not in ALLOWED_IMAGE_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please upload a JPEG, PNG or WebP image.",
        )
    raw = await file.read()
    if len(raw) > MAX_AVATAR_BYTES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Image is too large (max 5 MB).",
        )
    try:
        _save_square_jpeg(raw, AVATAR_DIR / f"{user.id}.jpg")
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="That file doesn't look like a valid image.",
        )

    # Stable filename + a cache-busting version so clients refetch after a change.
    version = int(datetime.now(timezone.utc).timestamp())
    user.avatar_url = f"/uploads/avatars/{user.id}.jpg?v={version}"
    db.commit()
    db.refresh(user)
    return UserResponse.model_validate(user)


@router.delete(
    "/me/avatar",
    response_model=UserResponse,
    summary="Remove the current user's profile picture",
)
def delete_avatar(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> UserResponse:
    if user.avatar_url:
        try:
            (AVATAR_DIR / f"{user.id}.jpg").unlink(missing_ok=True)
        except Exception:
            pass
        user.avatar_url = None
        db.commit()
        db.refresh(user)
    return UserResponse.model_validate(user)


@router.get(
    "/me/wallets",
    response_model=WalletListResponse,
    summary="List wallets owned by the current user",
)
def my_wallets(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_approved_user),
) -> WalletListResponse:
    wallets = list_wallets(db, user)
    total = sum((w.balance for w in wallets), Decimal("0"))
    return WalletListResponse(
        items=[WalletDTO.model_validate(w) for w in wallets],
        total_balance=total,
    )


# ─── Personal info ─────────────────────────────────────────────────────────
@router.patch(
    "/me",
    response_model=UserResponse,
    summary="Update the current user's profile (name, phone)",
)
def update_me(
    payload: ProfileUpdateRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> UserResponse:
    if payload.full_name is not None:
        user.full_name = payload.full_name.strip()
    if payload.phone is not None:
        new_phone = payload.phone.strip() or None
        if new_phone and new_phone != user.phone:
            clash = (
                db.query(User)
                .filter(User.phone == new_phone, User.id != user.id)
                .first()
            )
            if clash:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="That phone number is already in use.",
                )
        user.phone = new_phone
    db.commit()
    db.refresh(user)
    return to_user_response(user)


# ─── Notification preferences ──────────────────────────────────────────────
class NotificationPrefsDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    push_enabled: bool
    sms_enabled: bool
    email_enabled: bool
    txn_alerts: bool
    fraud_alerts: bool
    marketing: bool


class NotificationPrefsUpdate(BaseModel):
    push_enabled: bool | None = None
    sms_enabled: bool | None = None
    email_enabled: bool | None = None
    txn_alerts: bool | None = None
    fraud_alerts: bool | None = None
    marketing: bool | None = None


def _get_or_create_prefs(db: Session, user: User) -> NotificationPreference:
    prefs = (
        db.query(NotificationPreference)
        .filter(NotificationPreference.user_id == user.id)
        .first()
    )
    if prefs is None:
        prefs = NotificationPreference(user_id=user.id)
        db.add(prefs)
        db.commit()
        db.refresh(prefs)
    return prefs


@router.get(
    "/me/notifications",
    response_model=NotificationPrefsDTO,
    summary="Get the current user's notification preferences",
)
def get_notifications(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> NotificationPrefsDTO:
    return NotificationPrefsDTO.model_validate(_get_or_create_prefs(db, user))


@router.put(
    "/me/notifications",
    response_model=NotificationPrefsDTO,
    summary="Update the current user's notification preferences",
)
def update_notifications(
    payload: NotificationPrefsUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> NotificationPrefsDTO:
    prefs = _get_or_create_prefs(db, user)
    for field, value in payload.model_dump(exclude_none=True).items():
        setattr(prefs, field, value)
    db.commit()
    db.refresh(prefs)
    return NotificationPrefsDTO.model_validate(prefs)
