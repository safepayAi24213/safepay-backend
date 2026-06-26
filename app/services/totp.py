"""TOTP (Google Authenticator) helpers — secret generation, QR provisioning
URI rendering, and code verification.

Only admin & analyst accounts use this. Mobile users (role=user) keep their
existing PIN/OTP flow and leave totp_secret null.
"""

from __future__ import annotations

import io

import pyotp
import qrcode
from qrcode.image.svg import SvgPathImage

from app.config import settings


ISSUER = settings.app_name


def generate_secret() -> str:
    """Random base32 secret compatible with Google Authenticator."""
    return pyotp.random_base32()


def provisioning_uri(*, secret: str, account: str) -> str:
    """otpauth:// URI for the authenticator app to import."""
    return pyotp.TOTP(secret).provisioning_uri(name=account, issuer_name=ISSUER)


def qr_svg(uri: str) -> str:
    """Render the provisioning URI as an inline SVG string (no PIL required)."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=2,
    )
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(image_factory=SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode("utf-8")


def verify(secret: str, code: str) -> bool:
    """Verify a 6-digit code with a 1-step grace window (≈30s tolerance)."""
    if not secret or not code:
        return False
    code = code.strip().replace(" ", "")
    try:
        return pyotp.TOTP(secret).verify(code, valid_window=1)
    except Exception:
        return False
