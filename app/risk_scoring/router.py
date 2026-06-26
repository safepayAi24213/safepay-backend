"""Risk-scoring read endpoints + admin ML controls."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user, require_role
from app.database import get_db
from app.models.user import User, UserRole
from app.schemas.risk import BehavioralProfileDTO, RiskScoreDTO, SignalDTO
from app.schemas.transaction import TransactionCreate
from app.services.behavioral import get_or_create_profile
from app.services.ml_scorer import get_ml_scorer, reload_ml_scorer
from app.services.risk_engine import score as risk_score

router = APIRouter()


@router.post(
    "/score-preview",
    response_model=RiskScoreDTO,
    summary="Score a hypothetical transaction without persisting it",
)
def score_preview(
    payload: TransactionCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> RiskScoreDTO:
    d = risk_score(db, user, payload)
    return RiskScoreDTO(
        level=d.level,
        score=d.score,
        confidence=d.confidence,
        signals=[SignalDTO(code=s.code, label=s.label, weight=s.weight) for s in d.signals],
        summary=d.summary,
        ml_probability=d.ml_probability,
        rule_score=d.rule_score,
    )


@router.get(
    "/profile/me",
    response_model=BehavioralProfileDTO,
    summary="Get the current user's behavioural profile (Phase 4 feature store)",
)
def my_profile(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> BehavioralProfileDTO:
    profile = get_or_create_profile(db, user)
    return BehavioralProfileDTO.model_validate(profile)


@router.get(
    "/ml/status",
    summary="Is the ML scorer model loaded?",
)
def ml_status() -> dict:
    s = get_ml_scorer()
    return {"loaded": s.is_available()}


@router.post(
    "/ml/reload",
    summary="Reload the ML scorer from disk (admin only — call after retraining)",
)
def ml_reload(_: User = Depends(require_role(UserRole.ADMIN))) -> dict:
    loaded = reload_ml_scorer()
    return {"loaded": loaded}
