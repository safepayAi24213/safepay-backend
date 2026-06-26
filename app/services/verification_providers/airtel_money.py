"""AirtelMoneyProvider — STUB for a future OFFICIAL Airtel Money integration.

Intentionally NOT implemented. Resolving the account-holder name for an Airtel
number requires a signed Airtel Money partner agreement and official API access.

Until that exists, this provider must stay a stub. Do NOT implement any
unofficial, scraped, or reverse-engineered phone-number-to-identity lookup here.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.schemas.recipient import (
    RecipientVerificationRequest,
    RecipientVerificationResult,
)


class AirtelMoneyProvider:
    name = "airtel_money"

    def verify(
        self, db: Session, req: RecipientVerificationRequest
    ) -> RecipientVerificationResult:
        raise NotImplementedError(
            "Airtel Money recipient verification requires an official partner "
            "integration and is not available."
        )
