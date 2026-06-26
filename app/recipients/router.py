"""Recipient verification + preview endpoints.

Internal-only: the single source of truth is SafePay's users table. There is
no telecom or external phone-number-to-identity lookup. Names are always
returned masked.

  POST /api/v1/recipients/verify    full verification (+ optional name match)
  GET  /api/v1/recipients/preview   lightweight pre-send preview
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user
from app.database import get_db
from app.models.transaction import MoneySource
from app.models.user import User
from app.schemas.recipient import (
    RecipientPreviewResponse,
    RecipientVerificationRequest,
    RecipientVerificationResult,
)
from app.services.recipient_verification import (
    get_internal_recipient_service,
    get_verification_service,
)

router = APIRouter()


@router.post(
    "/verify",
    response_model=RecipientVerificationResult,
    summary="Verify a recipient against SafePay's internal records (masked)",
)
def verify(
    payload: RecipientVerificationRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> RecipientVerificationResult:
    service = get_verification_service()
    # `requested_by` records who asked, for the audit trail.
    return service.verify(db, payload, requested_by=user.id)


@router.get(
    "/preview",
    response_model=RecipientPreviewResponse,
    summary="Pre-send recipient preview from internal KYC only (found/not_found)",
)
def preview(
    phone: str = Query(..., min_length=4, max_length=40),
    source: MoneySource = Query(default=MoneySource.MTN_MOMO),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> RecipientPreviewResponse:
    service = get_internal_recipient_service()
    return service.preview(db, phone=phone, source=source)
