"""Risk-scoring read endpoints + admin ML controls."""

from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user, require_role
from app.database import SessionLocal, get_db
from app.models.user import User, UserRole
from app.schemas.risk import BehavioralProfileDTO, RiskScoreDTO, SignalDTO
from app.schemas.transaction import TransactionCreate
from app.services.adaptive_trainer import force_retrain, get_retrain_status
from app.services.behavioral import get_or_create_profile
from app.services.ml_scorer import get_feature_importances, get_ml_scorer, reload_ml_scorer
from app.services.risk_engine import score as risk_score

router = APIRouter()


def _force_retrain_background(triggered_by: str) -> None:
    with SessionLocal() as db:
        force_retrain(db, triggered_by=triggered_by)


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


@router.get(
    "/ml/features",
    summary="ML model feature names, descriptions, and importances",
)
def ml_features(
    _: User = Depends(require_role(UserRole.ADMIN)),
) -> dict:
    """Return the 8 ML features with plain-language descriptions and their
    importance scores from the trained Gradient Boosting model.
    Useful for explaining to non-technical stakeholders what the model uses.
    """
    scorer = get_ml_scorer()
    return {
        "model_loaded": scorer.is_available(),
        "model_type": "GradientBoostingClassifier (sklearn)",
        "total_features": 8,
        "blend_rule_weight": 0.60,
        "blend_ml_weight": 0.40,
        "features": get_feature_importances(),
    }


@router.get(
    "/ml/retrain-status",
    summary="How many new labeled alerts have accumulated since the last retrain",
)
def ml_retrain_status(
    db: Session = Depends(get_db),
    _: User = Depends(require_role(UserRole.ADMIN)),
) -> dict:
    return get_retrain_status(db)


@router.post(
    "/ml/retrain",
    summary="Trigger an immediate model retrain + reload (admin only)",
)
def ml_retrain(
    background_tasks: BackgroundTasks,
    me: User = Depends(require_role(UserRole.ADMIN)),
) -> dict:
    background_tasks.add_task(_force_retrain_background, f"admin/{me.id}")
    return {"status": "retrain queued", "triggered_by": f"admin/{me.id}"}
