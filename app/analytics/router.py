"""Personal analytics aggregates."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user
from app.database import get_db
from app.models.user import User
from app.schemas.analytics import AnalyticsResponse
from app.services.analytics import compute_user_analytics

router = APIRouter()


@router.get("/health")
def health() -> dict[str, str]:
    return {"module": "analytics", "status": "ok"}


@router.get(
    "/me",
    response_model=AnalyticsResponse,
    summary="Compute the current user's spend/receive/risk analytics",
)
def my_analytics(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> AnalyticsResponse:
    return compute_user_analytics(db, user)
