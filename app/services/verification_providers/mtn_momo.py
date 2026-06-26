"""MtnMoMoProvider — STUB for a future OFFICIAL MTN MoMo integration.

Intentionally NOT implemented. Resolving the account-holder name for an MTN
number requires:
  - a signed MTN MoMo partner agreement,
  - sandbox + production API credentials,
  - the official "Account Holder" / KYC API scope.

Until that exists, this provider must stay a stub. Do NOT implement any
unofficial, scraped, or reverse-engineered phone-number-to-identity lookup here.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.schemas.recipient import (
    RecipientVerificationRequest,
    RecipientVerificationResult,
)


class MtnMoMoProvider:
    name = "mtn_momo"

    def verify(
        self, db: Session, req: RecipientVerificationRequest
    ) -> RecipientVerificationResult:
        raise NotImplementedError(
            "MTN MoMo recipient verification requires an official partner "
            "integration and is not available."
        )
