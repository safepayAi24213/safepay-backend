"""Recipient verification providers.

A provider answers ONE question: "does this phone belong to a known account,
and what (masked) name is on record?"

  - LocalRegistryProvider  → SafePay's own users table. The only enabled
                             provider. Works today, no external dependency.
  - MtnMoMoProvider        → STUB. Official MTN MoMo integration only.
  - AirtelMoneyProvider    → STUB. Official Airtel Money integration only.

The telco providers raise NotImplementedError on purpose: they must never be
backed by unofficial or scraped phone-number-to-identity data. They exist only
to document the future integration seam.
"""

from app.services.verification_providers.airtel_money import AirtelMoneyProvider
from app.services.verification_providers.local import LocalRegistryProvider
from app.services.verification_providers.mtn_momo import MtnMoMoProvider

__all__ = ["LocalRegistryProvider", "MtnMoMoProvider", "AirtelMoneyProvider"]
