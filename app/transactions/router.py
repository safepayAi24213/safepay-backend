"""HTTP endpoints for sending + listing transactions."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_approved_user
from app.database import get_db
from app.models.user import User
from app.schemas.risk import RiskScoreDTO, SignalDTO
from app.schemas.transaction import (
    ReceivedListResponse,
    ReceivedTransactionResponse,
    TransactionCreate,
    TransactionCreateResponse,
    TransactionListResponse,
    TransactionResponse,
)
from app.services.transactions import (
    TransactionBlockedError,
    TransactionValidationError,
    create_transaction,
    get_transaction,
    list_received_transactions,
    list_user_transactions,
)

router = APIRouter()


def _decision_to_dto(decision) -> RiskScoreDTO:
    return RiskScoreDTO(
        level=decision.level,
        score=decision.score,
        confidence=decision.confidence,
        signals=[SignalDTO(code=s.code, label=s.label, weight=s.weight) for s in decision.signals],
        summary=decision.summary,
        ml_probability=decision.ml_probability,
        rule_score=decision.rule_score,
    )


@router.post(
    "",
    response_model=TransactionCreateResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Send money / pay a bill (scored by SafePay AI before persistence)",
    responses={
        422: {"description": "Risk engine blocked the transaction"},
    },
)
def create(
    payload: TransactionCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_approved_user),
) -> TransactionCreateResponse:
    try:
        txn, decision = create_transaction(db, user, payload)
    except TransactionValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except TransactionBlockedError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "message": str(exc),
                "risk": _decision_to_dto(exc.decision).model_dump(mode="json"),
            },
        )

    return TransactionCreateResponse(
        transaction=TransactionResponse.model_validate(txn),
        risk=_decision_to_dto(decision),
    )


@router.get(
    "",
    response_model=TransactionListResponse,
    summary="List the current user's transactions (newest first)",
)
def list_(
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    kind: str | None = Query(default=None),
    status_: str | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_approved_user),
) -> TransactionListResponse:
    rows, total = list_user_transactions(
        db, user, limit=limit, offset=offset, kind=kind, status=status_,
    )
    return TransactionListResponse(
        items=[TransactionResponse.model_validate(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/received",
    response_model=ReceivedListResponse,
    summary="List transfers the current user has received (newest first)",
)
def received(
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_approved_user),
) -> ReceivedListResponse:
    rows, total = list_received_transactions(db, user, limit=limit, offset=offset)
    return ReceivedListResponse(
        items=[
            ReceivedTransactionResponse(
                id=t.id,
                sender_name=sender_name,
                sender_phone=sender_phone,
                sender_avatar_url=sender_avatar_url,
                source=t.source,
                amount=t.amount,
                note=t.note,
                status=t.status,
                created_at=t.created_at,
            )
            for (t, sender_name, sender_phone, sender_avatar_url) in rows
        ],
        total=total,
    )


@router.get(
    "/{txn_id}",
    response_model=TransactionResponse,
    summary="Get one of the current user's transactions",
)
def detail(
    txn_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_approved_user),
) -> TransactionResponse:
    txn = get_transaction(db, user, txn_id)
    if not txn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Transaction not found")
    return TransactionResponse.model_validate(txn)
