"""Recipient verification service — the internal-only abstraction layer.

Responsibilities:
  - pick a verification provider (today: always the local SafePay registry),
  - apply the name-masking privacy policy to every result,
  - cache + audit results in `recipient_verifications`.

Callers (the /recipients endpoints and the risk engine) never know or care
which provider answered. Swapping in an official telco provider later is a
one-line change in `build_service()` — the contract here is unchanged.

Strictly internal: the only enabled source of truth is SafePay's users table.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Optional, Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.recipient_verification import (
    RecipientVerification,
    VerificationStatus,
)
from app.schemas.recipient import (
    RecipientPreviewResponse,
    RecipientVerificationRequest,
    RecipientVerificationResult,
)
from app.services.verification_providers import (
    AirtelMoneyProvider,
    LocalRegistryProvider,
    MtnMoMoProvider,
)
from app.services.verification_providers.local import normalize_phone

# How long a cached verification stays valid before we re-check the registry.
CACHE_TTL = timedelta(minutes=10)


# ─── Privacy: name masking ─────────────────────────────────────────────────

def mask_name(name: str | None) -> Optional[str]:
    """Mask a full name so the raw legal name is never disclosed.

    "Jean Claude Habimana" -> "J*** C*** H***"
    """
    if not name:
        return None
    tokens = [t for t in re.split(r"\s+", name.strip()) if t]
    return " ".join(f"{t[0].upper()}***" for t in tokens) or None


# ─── Provider contract ─────────────────────────────────────────────────────

class VerificationProvider(Protocol):
    """Every source of truth (local registry, future telcos) implements this."""

    name: str

    def verify(
        self, db: Session, req: RecipientVerificationRequest
    ) -> RecipientVerificationResult: ...


# ─── Service ───────────────────────────────────────────────────────────────

class RecipientVerificationService:
    def __init__(self, providers: dict[str, VerificationProvider], *, default: str):
        self._providers = providers
        self._default = default

    def _select(self, req: RecipientVerificationRequest) -> VerificationProvider:
        """Pick a provider. Today this is always the local registry.

        Future: route by `req.source` to an official telco provider once one is
        enabled in `build_service()`. Unknown/disabled keys fall back to local.
        """
        from app.config import settings

        key = getattr(settings, "verification_provider", None) or self._default
        return self._providers.get(key, self._providers[self._default])

    def _mask(self, result: RecipientVerificationResult) -> RecipientVerificationResult:
        if result.display_name:
            result = result.model_copy(update={"display_name": mask_name(result.display_name)})
        return result

    def check(
        self, db: Session, req: RecipientVerificationRequest
    ) -> RecipientVerificationResult:
        """Pure read — verify + mask, NO persistence. Used during risk scoring."""
        provider = self._select(req)
        result = provider.verify(db, req)
        return self._mask(result)

    def _cached(
        self, db: Session, req: RecipientVerificationRequest, now: datetime
    ) -> Optional[RecipientVerification]:
        digits = normalize_phone(req.recipient_phone)
        row = db.execute(
            select(RecipientVerification)
            .where(RecipientVerification.phone_digits == digits)
            .where(RecipientVerification.source == req.source)
            .where(RecipientVerification.expires_at > now)
            .order_by(RecipientVerification.verified_at.desc())
        ).scalars().first()
        return row

    def verify(
        self,
        db: Session,
        req: RecipientVerificationRequest,
        *,
        requested_by: Optional[str] = None,
    ) -> RecipientVerificationResult:
        """Full path: cache lookup → provider → mask → persist (cache + audit)."""
        now = datetime.now(timezone.utc)

        # Cache fast-path only when there's no name to match — the cache stores
        # the registry answer (masked name), not enough to recompute a name
        # match against THIS request's typed name. When a name is supplied we
        # always recompute fresh for correctness.
        if not req.name_entered:
            cached = self._cached(db, req, now)
            if cached is not None:
                return RecipientVerificationResult(
                    status=cached.status,
                    display_name=cached.display_name,  # already masked at write time
                    provider=cached.provider,
                    confidence=100,
                    verified_at=cached.verified_at,
                    cached=True,
                )

        result = self.check(db, req)  # provider + masking

        # Persist (cache + audit). display_name is already masked.
        row = RecipientVerification(
            phone_digits=normalize_phone(req.recipient_phone),
            source=req.source,
            status=result.status,
            display_name=result.display_name,
            provider=result.provider,
            requested_by=requested_by,
            expires_at=now + CACHE_TTL,
        )
        db.add(row)
        db.commit()
        db.refresh(row)

        result = result.model_copy(update={"verified_at": row.verified_at, "cached": False})
        return result


# ─── Internal preview service (thin, for GET /recipients/preview) ───────────

class InternalRecipientService:
    """Internal-KYC-only recipient preview.

    Accepts a phone number, normalises it, looks it up in SafePay's database,
    and reports whether the user exists — with a MASKED name and KYC status.
    Never guesses identity for non-users.
    """

    def __init__(self, service: RecipientVerificationService):
        self._service = service

    def preview(
        self, db: Session, *, phone: str, source
    ) -> RecipientPreviewResponse:
        req = RecipientVerificationRequest(recipient_phone=phone, source=source)
        result = self._service.check(db, req)  # read-only, masked
        if result.status == VerificationStatus.UNREGISTERED:
            return RecipientPreviewResponse(status="not_found")
        return RecipientPreviewResponse(
            status="found",
            display_name=result.display_name,   # masked
            kyc_status=result.kyc_status,
        )


# ─── Singletons ────────────────────────────────────────────────────────────

def build_service() -> RecipientVerificationService:
    return RecipientVerificationService(
        providers={
            "local": LocalRegistryProvider(),
            # Telco providers are registered but DISABLED — they raise
            # NotImplementedError. Uncomment only when an OFFICIAL integration
            # exists, then route to them in `_select`.
            # "mtn_momo": MtnMoMoProvider(),
            # "airtel_money": AirtelMoneyProvider(),
        },
        default="local",
    )


_service: Optional[RecipientVerificationService] = None
_internal: Optional[InternalRecipientService] = None


def get_verification_service() -> RecipientVerificationService:
    global _service
    if _service is None:
        _service = build_service()
    return _service


def get_internal_recipient_service() -> InternalRecipientService:
    global _internal
    if _internal is None:
        _internal = InternalRecipientService(get_verification_service())
    return _internal
