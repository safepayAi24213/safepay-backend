"""Pydantic schemas (API contracts) for recipient verification + preview.

Privacy note: responses NEVER contain a full raw legal name. `display_name`
is always masked (e.g. "Jean Claude Habimana" -> "J*** C*** H***"). The source
of truth is strictly SafePay's internal users table.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field

from app.models.recipient_verification import VerificationStatus
from app.models.transaction import MoneySource


# ─── /recipients/verify ────────────────────────────────────────────────────

class RecipientVerificationRequest(BaseModel):
    """Body for POST /recipients/verify."""

    recipient_phone: str = Field(min_length=4, max_length=40)
    source: MoneySource
    # Optional: the name the sender typed, so we can compute a match/mismatch
    # WITHOUT disclosing the registered name in full.
    name_entered: Optional[str] = Field(default=None, max_length=120)


class RecipientVerificationResult(BaseModel):
    """Result of an internal verification."""

    model_config = ConfigDict(from_attributes=True)

    status: VerificationStatus
    display_name: Optional[str] = None       # masked, never raw
    name_matches: Optional[bool] = None       # vs name_entered, if provided
    kyc_status: Optional[str] = None          # "verified" | "pending" | "unverified"
    provider: str = "local"
    confidence: int = 0                       # 0–100
    verified_at: Optional[datetime] = None
    cached: bool = False


# ─── /recipients/preview ───────────────────────────────────────────────────

class RecipientPreviewResponse(BaseModel):
    """Lightweight pre-send preview (GET /recipients/preview).

    `status` is "found" only when the number belongs to a SafePay user.
    For everyone else it is "not_found" — SafePay does not infer or guess
    identities for non-users.
    """

    status: str                               # "found" | "not_found"
    display_name: Optional[str] = None        # masked when found, else null
    kyc_status: Optional[str] = None          # present when found, if available
