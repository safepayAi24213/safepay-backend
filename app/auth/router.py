"""Authentication endpoints: register, login, current user, OTP,
plus the onboarding triplet (verify-id, pin, link-money).
"""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
import secrets
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, status, File, Query, UploadFile
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select
from sqlalchemy.orm import Session

from fastapi import Request

from app.auth.dependencies import get_current_user
from app.database import get_db
from app.models.login_event import LoginStatus
from app.models.money_account import MoneyAccount
from app.models.user import User, UserRole, RegistrationStatus, role_value
from app.models.wallet import Wallet
from app.storage import UPLOAD_DIR
from app.schemas.forgot_password import (
    ChangePasswordRequest,
    ChangePasswordResponse,
    ForgotPasswordRequest,
    ForgotPasswordResponse,
    ResetPasswordPhoneRequest,
    ResetPasswordRequest,
    ResetPasswordResponse,
    ResetPinPhoneRequest,
)
from app.models.otp import OtpPurpose
from app.schemas.onboarding import (
    LinkedMoneyAccountDTO,
    LinkMoneyRequest,
    LoginPinRequest,
    SetPinRequest,
    SetPinResponse,
    VerifyIdRequest,
    VerifyIdResponse,
    VerifyPinRequest,
    VerifyPinResponse,
)
from app.schemas.otp import (
    OtpSendRequest,
    OtpSendResponse,
    OtpVerifyRequest,
    OtpVerifyResponse,
)
from app.schemas.totp import TotpSetupResponse, TotpVerifyRequest, TotpVerifyResponse
from app.schemas.user import Token, UserCreate, UserResponse, to_user_response
from app.services.otp import (
    OtpError,
    is_dev_environment,
    issue_otp,
    verify_otp,
    was_phone_verified,
)
from app.services.password_reset import ResetError, issue_reset_code, verify_and_consume
from app.models.audit_log import AuditAction
from app.services import totp as totp_svc
from app.services.audit import log_audit
from app.services.security import (
    create_access_token,
    hash_password,
    verify_password,
)
from app.services.sessions import open_session, record_login_event


def _client_ip(request: Request) -> str | None:
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else None


def _device_ctx(request: Request) -> dict:
    return {
        "device_id": request.headers.get("x-device-id"),
        "device_name": request.headers.get("x-device-name"),
        "platform": request.headers.get("x-platform"),
    }

router = APIRouter()


@router.post(
    "/register",
    response_model=Token,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new mobile user",
)
def register(payload: UserCreate, request: Request, db: Session = Depends(get_db)) -> Token:
    phone_taken = db.query(User).filter(User.phone == payload.phone).first()
    if phone_taken:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this phone already exists",
        )
    # Email is optional now; only enforce uniqueness when one is supplied.
    if payload.email:
        existing = db.query(User).filter(User.email == payload.email).first()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email already exists",
            )

    # Passwordless mobile signup: if no password is supplied, store a random
    # unusable hash (the column is NOT NULL). The customer authenticates by PIN.
    raw_password = payload.password or secrets.token_urlsafe(32)
    # Passwordless signup verifies the phone OTP *before* the account exists, so
    # the verify side-effect can't flag the user. Honour that prior verification.
    phone_verified = was_phone_verified(db, phone=payload.phone)
    user = User(
        email=payload.email,
        full_name=payload.full_name,
        phone=payload.phone,
        hashed_password=hash_password(raw_password),
        role=UserRole.USER.value,
        registration_status=RegistrationStatus.pending_review,
        is_verified=phone_verified,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    ctx = _device_ctx(request)
    ip = _client_ip(request)
    open_session(
        db, user=user,
        device_id=ctx["device_id"], device_name=ctx["device_name"],
        platform=ctx["platform"], ip_address=ip,
    )
    record_login_event(
        db, user=user, email_attempted=user.email or user.phone, status=LoginStatus.SUCCESS,
        device_id=ctx["device_id"], device_name=ctx["device_name"],
        platform=ctx["platform"], ip_address=ip, reason="register",
    )

    token, expires_in = create_access_token(subject=user.id, role=user.role)
    # mobile users (role=user) don't need TOTP — set mfa_verified=true so the
    # mobile app's downstream API calls aren't blocked by web-only checks.
    return Token(
        access_token=token,
        token_type="bearer",
        expires_in=expires_in,
        user=to_user_response(user),
        mfa_required=False,
        mfa_enrolled=False,
        mfa_verified=True,
    )


@router.post(
    "/login",
    response_model=Token,
    summary="Login (OAuth2 password flow — usable from /docs)",
)
def login(
    request: Request,
    form: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
) -> Token:
    ctx = _device_ctx(request)
    ip = _client_ip(request)
    identifier = (form.username or "").strip()
    # Accept either email or phone as the "username" — the mobile login form
    # is labelled "Email or phone", so honour both.
    user = (
        db.query(User)
        .filter((User.email == identifier) | (User.phone == identifier))
        .first()
    )

    if not user or not verify_password(form.password, user.hashed_password):
        record_login_event(
            db, user=user, email_attempted=form.username,
            status=LoginStatus.FAILURE,
            device_id=ctx["device_id"], device_name=ctx["device_name"],
            platform=ctx["platform"], ip_address=ip,
            reason="bad_credentials",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not user.is_active:
        record_login_event(
            db, user=user, email_attempted=form.username,
            status=LoginStatus.BLOCKED,
            device_id=ctx["device_id"], device_name=ctx["device_name"],
            platform=ctx["platform"], ip_address=ip, reason="account_disabled",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled",
        )

    open_session(
        db, user=user,
        device_id=ctx["device_id"], device_name=ctx["device_name"],
        platform=ctx["platform"], ip_address=ip,
    )
    record_login_event(
        db, user=user, email_attempted=user.email or user.phone, status=LoginStatus.SUCCESS,
        device_id=ctx["device_id"], device_name=ctx["device_name"],
        platform=ctx["platform"], ip_address=ip, reason="login",
    )

    # Web roles (admin/analyst/compliance) must complete TOTP only if they have enrolled.
    mfa_enrolled = (
        role_value(user.role) in {
            UserRole.ADMIN.value, UserRole.ANALYST.value, UserRole.COMPLIANCE.value
        }
        and bool(user.totp_secret)
        and bool(user.totp_enrolled_at)
    )
    mfa_required = mfa_enrolled

    # First-leg token has mfa=False. Admin endpoints reject this token until
    # the user calls /auth/totp/verify with a valid code to upgrade it.
    token, expires_in = create_access_token(
        subject=user.id, role=user.role, mfa=not mfa_required,
    )
    return Token(
        access_token=token,
        token_type="bearer",
        expires_in=expires_in,
        user=to_user_response(user),
        mfa_required=mfa_required,
        mfa_enrolled=mfa_enrolled,
        mfa_verified=not mfa_required,
    )


@router.post(
    "/login-pin",
    response_model=Token,
    summary="Mobile login with mobile number + transaction PIN",
)
def login_pin(
    request: Request,
    payload: LoginPinRequest,
    db: Session = Depends(get_db),
) -> Token:
    ctx = _device_ctx(request)
    ip = _client_ip(request)
    phone = payload.phone.strip()
    user = db.query(User).filter(User.phone == phone).first()

    # Generic failure for unknown phone, no PIN set, or wrong PIN — never leak
    # which of the three it was.
    pin_ok = bool(user and user.hashed_pin and verify_password(payload.pin, user.hashed_pin))
    if not pin_ok:
        record_login_event(
            db, user=user, email_attempted=phone,
            status=LoginStatus.FAILURE,
            device_id=ctx["device_id"], device_name=ctx["device_name"],
            platform=ctx["platform"], ip_address=ip,
            reason="bad_pin",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid mobile number or PIN",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not user.is_active:
        record_login_event(
            db, user=user, email_attempted=phone,
            status=LoginStatus.BLOCKED,
            device_id=ctx["device_id"], device_name=ctx["device_name"],
            platform=ctx["platform"], ip_address=ip, reason="account_disabled",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled",
        )

    open_session(
        db, user=user,
        device_id=ctx["device_id"], device_name=ctx["device_name"],
        platform=ctx["platform"], ip_address=ip,
    )
    record_login_event(
        db, user=user, email_attempted=user.email or user.phone, status=LoginStatus.SUCCESS,
        device_id=ctx["device_id"], device_name=ctx["device_name"],
        platform=ctx["platform"], ip_address=ip, reason="login_pin",
    )

    # Mobile customers (role=user) never carry the admin TOTP requirement.
    token, expires_in = create_access_token(
        subject=user.id, role=user.role, mfa=True,
    )
    return Token(
        access_token=token,
        token_type="bearer",
        expires_in=expires_in,
        user=to_user_response(user),
        mfa_required=False,
        mfa_enrolled=False,
        mfa_verified=True,
    )


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Get the currently-authenticated user",
)
def me(user: User = Depends(get_current_user)) -> UserResponse:
    return to_user_response(user)


# ─── OTP ──────────────────────────────────────────────────────────────────

@router.post(
    "/otp/send",
    response_model=OtpSendResponse,
    summary="Generate and 'send' an OTP to the given phone for a given purpose",
)
def otp_send(
    payload: OtpSendRequest,
    db: Session = Depends(get_db),
) -> OtpSendResponse:
    # If a user already exists for this phone, attach the OTP to them.
    user = db.query(User).filter(User.phone == payload.phone).first()

    try:
        record, raw_code = issue_otp(
            db, phone=payload.phone, purpose=payload.purpose,
            user_id=user.id if user else None,
        )
    except Exception as exc:  # OtpError or otherwise
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    return OtpSendResponse(
        sent=True,
        purpose=payload.purpose,
        phone=record.phone,
        expires_at=record.expires_at,
        debug_code=raw_code if is_dev_environment() else None,
    )


@router.post(
    "/otp/verify",
    response_model=OtpVerifyResponse,
    summary="Verify an OTP previously sent for a (phone, purpose) pair",
)
def otp_verify(
    payload: OtpVerifyRequest,
    db: Session = Depends(get_db),
) -> OtpVerifyResponse:
    try:
        record = verify_otp(
            db, phone=payload.phone, code=payload.code, purpose=payload.purpose,
        )
    except OtpError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    return OtpVerifyResponse(
        verified=True,
        purpose=record.purpose,
        phone=record.phone,
    )


# ─── Onboarding: Verify ID / Set PIN / Link Money ────────────────────────

@router.post(
    "/verify-id",
    response_model=VerifyIdResponse,
    summary="Submit national ID / passport for KYC",
)
def verify_id(
    payload: VerifyIdRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> VerifyIdResponse:
    user.national_id = payload.national_id.strip()
    user.id_type = payload.id_type
    user.id_verified_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)
    return VerifyIdResponse(
        id_type=user.id_type,
        national_id=user.national_id,
        id_verified_at=user.id_verified_at,
    )


@router.post(
    "/verify-id/document",
    summary="Upload image of National ID/Passport for KYC",
)
async def upload_id_document(
    file: UploadFile = File(...),
    side: str = Query("front", description="Which side of the ID: 'front' or 'back'"),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    suffix = Path(file.filename or "id.jpg").suffix.lower()
    if suffix not in (".jpg", ".jpeg", ".png"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid image format. JPEG or PNG required."
        )

    # Save file
    doc_dir = UPLOAD_DIR / "documents"
    doc_dir.mkdir(parents=True, exist_ok=True)
    filename = f"{user.id}_{uuid.uuid4().hex}{suffix}"
    file_path = doc_dir / filename

    # Read content
    contents = await file.read()
    with open(file_path, "wb") as f:
        f.write(contents)

    url = f"/uploads/documents/{filename}"
    if side.lower() == "back":
        user.id_document_back_url = url
    else:
        user.id_document_url = url
    user.registration_status = RegistrationStatus.pending_review
    db.commit()
    db.refresh(user)
    return {"id_document_url": user.id_document_url, "id_document_back_url": user.id_document_back_url}


@router.post(
    "/pin",
    response_model=SetPinResponse,
    summary="Set a transaction PIN (separate from password)",
)
def set_pin(
    payload: SetPinRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> SetPinResponse:
    user.hashed_pin = hash_password(payload.pin)
    db.commit()
    return SetPinResponse(set=True)


@router.post(
    "/pin/verify",
    response_model=VerifyPinResponse,
    summary="Check the user's PIN (used by sensitive-action MFA flows)",
)
def verify_pin(
    payload: VerifyPinRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> VerifyPinResponse:
    if not user.hashed_pin:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No PIN set")
    ok = verify_password(payload.pin, user.hashed_pin)
    if not ok:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Incorrect PIN")
    return VerifyPinResponse(verified=True)


@router.post(
    "/link-money",
    response_model=LinkedMoneyAccountDTO,
    status_code=status.HTTP_201_CREATED,
    summary="Link an MTN MoMo / Airtel Money account",
)
def link_money(
    payload: LinkMoneyRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> LinkedMoneyAccountDTO:
    existing = db.execute(
        select(MoneyAccount)
        .where(MoneyAccount.user_id == user.id)
        .where(MoneyAccount.source == payload.source)
        .where(MoneyAccount.account_number == payload.account_number)
    ).scalars().first()
    if existing:
        return LinkedMoneyAccountDTO.model_validate(existing)

    account = MoneyAccount(
        user_id=user.id,
        source=payload.source,
        account_number=payload.account_number.strip(),
        label=payload.label or payload.source.value,
    )
    db.add(account)

    # Ensure a wallet exists for this source so balance tracking has somewhere
    # to land. Balance starts at 0 — the RWF 5,000 welcome bonus is credited
    # only after an admin approves the account (see admin/router.py approve_user).
    wallet_exists = db.execute(
        select(Wallet).where(Wallet.user_id == user.id).where(Wallet.source == payload.source)
    ).scalars().first()
    if not wallet_exists:
        db.add(Wallet(
            user_id=user.id,
            source=payload.source,
            currency="RWF",
            balance=Decimal("0"),
        ))

    db.commit()
    db.refresh(account)
    return LinkedMoneyAccountDTO.model_validate(account)


@router.get(
    "/accounts",
    response_model=list[LinkedMoneyAccountDTO],
    summary="List the current user's linked money accounts",
)
def list_accounts(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[LinkedMoneyAccountDTO]:
    rows = db.execute(
        select(MoneyAccount)
        .where(MoneyAccount.user_id == user.id)
        .order_by(MoneyAccount.linked_at.desc())
    ).scalars().all()
    return [LinkedMoneyAccountDTO.model_validate(r) for r in rows]


@router.delete(
    "/link-money/{account_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Unlink a money account",
)
def unlink_money(
    account_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> None:
    account = db.get(MoneyAccount, account_id)
    if not account or account.user_id != user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Account not found"
        )
    db.delete(account)
    db.commit()


# ─── Forgot / reset password ─────────────────────────────────────────────

@router.post(
    "/forgot-password",
    response_model=ForgotPasswordResponse,
    summary="Send a password reset code to the email's owner",
)
def forgot_password(
    payload: ForgotPasswordRequest,
    db: Session = Depends(get_db),
) -> ForgotPasswordResponse:
    user = db.query(User).filter(User.email == payload.email).first()
    if not user:
        # Don't leak whether the email exists; pretend we sent.
        return ForgotPasswordResponse(sent=True, expires_in=600, debug_code=None)

    record, raw = issue_reset_code(db, user)
    return ForgotPasswordResponse(
        sent=True,
        expires_in=int((record.expires_at - record.created_at).total_seconds()) if record.created_at else 600,
        debug_code=raw if is_dev_environment() else None,
    )


@router.post(
    "/change-password",
    response_model=ChangePasswordResponse,
    summary="Change password for the currently authenticated user",
)
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> ChangePasswordResponse:
    if not verify_password(payload.current_password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Current password is incorrect.",
        )
    if len(payload.new_password) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be at least 8 characters.",
        )
    if payload.new_password == payload.current_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must differ from the current one.",
        )
    user.hashed_password = hash_password(payload.new_password)
    log_audit(
        db,
        request=request,
        actor=user,
        action=AuditAction.PASSWORD_CHANGED,
        entity_type="user",
        entity_id=user.id,
    )
    db.commit()
    return ChangePasswordResponse(changed=True)


@router.post(
    "/reset-password",
    response_model=ResetPasswordResponse,
    summary="Reset password using the code received via forgot-password",
)
def reset_password(
    payload: ResetPasswordRequest,
    db: Session = Depends(get_db),
) -> ResetPasswordResponse:
    user = db.query(User).filter(User.email == payload.email).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid email or code.",
        )
    try:
        verify_and_consume(db, user=user, code=payload.code, new_password=payload.new_password)
    except ResetError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    return ResetPasswordResponse(reset=True)


@router.post(
    "/reset-password-phone",
    response_model=ResetPasswordResponse,
    summary="Reset password via phone + OTP (mobile customers without email)",
)
def reset_password_phone(
    payload: ResetPasswordPhoneRequest,
    db: Session = Depends(get_db),
) -> ResetPasswordResponse:
    phone = payload.phone.strip()
    # Verify the OTP that was sent to this phone for the forgot_password purpose.
    try:
        verify_otp(db, phone=phone, code=payload.code, purpose=OtpPurpose.FORGOT_PASSWORD)
    except OtpError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    user = db.query(User).filter(User.phone == phone).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid phone or code."
        )
    if len(payload.new_password) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be at least 8 characters.",
        )
    user.hashed_password = hash_password(payload.new_password)
    db.commit()
    return ResetPasswordResponse(reset=True)


@router.post(
    "/reset-pin-phone",
    response_model=ResetPasswordResponse,
    summary="Reset transaction PIN via phone + OTP (mobile customers)",
)
def reset_pin_phone(
    payload: ResetPinPhoneRequest,
    db: Session = Depends(get_db),
) -> ResetPasswordResponse:
    phone = payload.phone.strip()
    try:
        verify_otp(db, phone=phone, code=payload.code, purpose=OtpPurpose.FORGOT_PASSWORD)
    except OtpError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    user = db.query(User).filter(User.phone == phone).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid phone or code."
        )
    user.hashed_pin = hash_password(payload.pin)
    db.commit()
    return ResetPasswordResponse(reset=True)


# ─── TOTP (Google Authenticator) for web admin/analyst ───────────────────

@router.post(
    "/totp/setup",
    response_model=TotpSetupResponse,
    summary="Generate or fetch the TOTP secret + QR for the current user",
)
def totp_setup(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> TotpSetupResponse:
    """Idempotent: returns the user's existing secret if already provisioned
    (so re-loading the page during enrolment yields the same QR); otherwise
    generates a fresh one. Only callable by admin/analyst — mobile users do
    not use TOTP."""
    if role_value(user.role) not in {UserRole.ADMIN.value, UserRole.ANALYST.value}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="TOTP is only available for admin/analyst accounts.",
        )

    if not user.totp_secret:
        user.totp_secret = totp_svc.generate_secret()
        db.commit()
        db.refresh(user)

    uri = totp_svc.provisioning_uri(secret=user.totp_secret, account=user.email)
    svg = totp_svc.qr_svg(uri)
    return TotpSetupResponse(
        enrolled=user.totp_enrolled_at is not None,
        secret=user.totp_secret,
        otpauth_uri=uri,
        qr_svg=svg,
        account=user.email,
        issuer=totp_svc.ISSUER,
    )


@router.post(
    "/totp/reset",
    response_model=TotpSetupResponse,
    summary="Reset TOTP enrolment for the current user (force re-enrol on next login)",
)
def totp_reset(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> TotpSetupResponse:
    """Clears the user's current TOTP secret + enrolment timestamp and issues
    a fresh secret. The caller must re-scan the new QR and re-verify before
    they can hit admin endpoints again."""
    if role_value(user.role) not in {UserRole.ADMIN.value, UserRole.ANALYST.value}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="TOTP is only available for admin/analyst accounts.",
        )
    user.totp_secret = totp_svc.generate_secret()
    user.totp_enrolled_at = None
    log_audit(
        db,
        request=request,
        actor=user,
        action=AuditAction.TOTP_RESET,
        entity_type="user",
        entity_id=user.id,
    )
    db.commit()
    db.refresh(user)
    uri = totp_svc.provisioning_uri(secret=user.totp_secret, account=user.email)
    svg = totp_svc.qr_svg(uri)
    return TotpSetupResponse(
        enrolled=False,
        secret=user.totp_secret,
        otpauth_uri=uri,
        qr_svg=svg,
        account=user.email,
        issuer=totp_svc.ISSUER,
    )
@router.post(
    "/totp/disable",
    response_model=dict[str, bool],
    summary="Disable TOTP 2FA for the current user",
)
def totp_disable(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, bool]:
    if role_value(user.role) not in {UserRole.ADMIN.value, UserRole.ANALYST.value, UserRole.COMPLIANCE.value}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="TOTP is only available for admin/analyst/compliance accounts.",
        )
    user.totp_secret = None
    user.totp_enrolled_at = None
    log_audit(
        db,
        request=request,
        actor=user,
        action=AuditAction.TOTP_RESET,
        entity_type="user",
        entity_id=user.id,
        extra={"disabled": True},
    )
    db.commit()
    return {"changed": True}



@router.post(
    "/totp/verify",
    response_model=TotpVerifyResponse,
    summary="Verify a TOTP code; upgrade the JWT to mfa=true",
)
def totp_verify(
    payload: TotpVerifyRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> TotpVerifyResponse:
    if role_value(user.role) not in {UserRole.ADMIN.value, UserRole.ANALYST.value}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="TOTP is only available for admin/analyst accounts.",
        )
    if not user.totp_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TOTP not set up. Call /auth/totp/setup first.",
        )
    if not totp_svc.verify(user.totp_secret, payload.code):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect or expired code. Try the latest one from your authenticator.",
        )

    first_time = user.totp_enrolled_at is None
    if first_time:
        user.totp_enrolled_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(user)

    token, expires_in = create_access_token(subject=user.id, role=user.role, mfa=True)
    return TotpVerifyResponse(
        verified=True,
        access_token=token,
        token_type="bearer",
        expires_in=expires_in,
        mfa_enrolled=True,
    )
