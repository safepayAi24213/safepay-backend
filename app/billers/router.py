"""Public catalog: billers the user can pay."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.biller import BillerDTO, BillerListResponse
from app.services.billers import list_active

router = APIRouter()


@router.get(
    "",
    response_model=BillerListResponse,
    summary="List billers a user can pay (utilities, telecoms, TV, internet)",
)
def billers(db: Session = Depends(get_db)) -> BillerListResponse:
    rows = list_active(db)
    return BillerListResponse(items=[BillerDTO.model_validate(r) for r in rows])
