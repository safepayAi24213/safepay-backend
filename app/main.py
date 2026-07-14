"""SafepayAI FastAPI entry point."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from app.admin.anomalies_router import router as anomalies_router
from app.admin.audit_router import router as audit_router
from app.admin.cases_router import router as cases_router
from app.admin.compliance_router import router as compliance_router
from app.admin.feedback_router import router as feedback_router
from app.admin.operations_router import router as operations_router
from app.admin.profiles_router import router as profiles_router
from app.admin.risk_engine_router import router as risk_engine_router
from app.admin.router import router as admin_router
from app.admin.rules_router import router as rules_router
from app.admin.security_router import router as security_router
from app.admin.system_router import router as system_router
from app.analytics.router import router as analytics_router
from app.auth.router import router as auth_router
from app.auth.security_router import router as auth_security_router
from app.billers.router import router as billers_router
from app.config import settings
from app.database import Base, SessionLocal, engine
from app.fraud.router import router as fraud_router
from app.realtime.router import router as realtime_router
from app.recipients.router import router as recipients_router
# Importing models registers them on Base.metadata so create_all picks them up.
from app.models import audit_log as _audit_log  # noqa: F401
from app.models import behavioral_profile as _behavioral_profile  # noqa: F401
from app.models import biller as _biller  # noqa: F401
from app.models import case_file as _case_file  # noqa: F401
from app.models import fraud_alert as _fraud_alert  # noqa: F401
from app.models import login_event as _login_event  # noqa: F401
from app.models import money_account as _money_account  # noqa: F401
from app.models import notification_preference as _notification_preference  # noqa: F401
from app.models import otp as _otp  # noqa: F401
from app.models import password_reset as _password_reset  # noqa: F401
from app.models import recipient_verification as _recipient_verification  # noqa: F401
from app.models import session as _session  # noqa: F401
from app.models import transaction as _transaction  # noqa: F401
from app.models import trusted_device as _trusted_device  # noqa: F401
from app.models import user as _user  # noqa: F401
from app.models import role as _role  # noqa: F401
from app.models import wallet as _wallet  # noqa: F401
from app.risk_scoring.router import router as risk_router
from app.services.billers import ensure_catalog
from app.services.bootstrap import ensure_admin
from app.storage import UPLOAD_DIR
from app.transactions.router import router as transactions_router
from app.users.router import router as users_router


# Dev-only idempotent schema patches. Production should use Alembic; this
# keeps the demo moving without rebuilding the DB on every additive change.
DEV_COLUMN_PATCHES = [
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS national_id VARCHAR(40)",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS id_type VARCHAR(20)",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS id_verified_at TIMESTAMP WITH TIME ZONE",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS hashed_pin VARCHAR(255)",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url VARCHAR(255)",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS id_document_back_url VARCHAR(255)",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret VARCHAR(64)",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enrolled_at TIMESTAMP WITH TIME ZONE",
    # Extend the user_role enum with COMPLIANCE if it isn't already there.
    "ALTER TYPE user_role ADD VALUE IF NOT EXISTS 'COMPLIANCE'",
    # New compliance/governance audit actions. SQLAlchemy stores the enum
    # MEMBER NAME (not the dotted value), so the PG labels are the names.
    "ALTER TYPE audit_action ADD VALUE IF NOT EXISTS 'DATA_EXPORTED'",
    "ALTER TYPE audit_action ADD VALUE IF NOT EXISTS 'REPORT_GENERATED'",
    # Contextual location columns for location-aware fraud detection.
    "ALTER TABLE transactions ADD COLUMN IF NOT EXISTS latitude NUMERIC(9, 6)",
    "ALTER TABLE transactions ADD COLUMN IF NOT EXISTS longitude NUMERIC(9, 6)",
    "ALTER TABLE behavioral_profiles ADD COLUMN IF NOT EXISTS home_latitude NUMERIC(9, 6)",
    "ALTER TABLE behavioral_profiles ADD COLUMN IF NOT EXISTS home_longitude NUMERIC(9, 6)",
    "ALTER TABLE behavioral_profiles ADD COLUMN IF NOT EXISTS location_samples INTEGER DEFAULT 0",
    "ALTER TABLE users ALTER COLUMN role TYPE VARCHAR(50) USING role::text",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS registration_status VARCHAR(20) DEFAULT 'approved'",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS rejection_reason VARCHAR(500)",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS id_document_url VARCHAR(255)",
    # Email is no longer required — mobile customers register with phone only.
    "ALTER TABLE users ALTER COLUMN email DROP NOT NULL",
]


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Capture the running loop so sync request handlers can push WebSocket
    # notifications via run_coroutine_threadsafe.
    from app.services.realtime import manager as realtime_manager

    realtime_manager.set_loop(asyncio.get_running_loop())
    Base.metadata.create_all(bind=engine)
    if settings.database_url.startswith("postgres"):
        # ALTER TYPE ADD VALUE must run with AUTOCOMMIT — Postgres won't allow
        # the new enum value to be referenced from the same transaction. Run
        # every patch with autocommit isolation to keep things simple.
        with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            for sql in DEV_COLUMN_PATCHES:
                try:
                    conn.execute(text(sql))
                except Exception as exc:
                    # Patches are idempotent-ish; log + continue rather than abort.
                    print(f"[lifespan] patch failed (likely already applied): {sql} → {exc}")
    # Ensure the biller catalog (reference data, not user-specific) is populated,
    # and that a default admin exists so the web app is usable out of the box.
    with SessionLocal() as db:
        ensure_catalog(db)
        ensure_admin(db)
    yield


app = FastAPI(
    title=f"{settings.app_name} API",
    description="Real-time fraud detection and risk-scoring platform",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Serve uploaded files (e.g. profile pictures) read-only at /uploads.
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/uploads", StaticFiles(directory=str(UPLOAD_DIR)), name="uploads")

API_PREFIX = "/api/v1"
app.include_router(realtime_router, tags=["realtime"])
app.include_router(auth_router, prefix=f"{API_PREFIX}/auth", tags=["auth"])
app.include_router(auth_security_router, prefix=f"{API_PREFIX}/auth", tags=["auth-security"])
app.include_router(users_router, prefix=f"{API_PREFIX}/users", tags=["users"])
app.include_router(
    transactions_router, prefix=f"{API_PREFIX}/transactions", tags=["transactions"]
)
app.include_router(fraud_router, prefix=f"{API_PREFIX}/fraud", tags=["fraud"])
app.include_router(risk_router, prefix=f"{API_PREFIX}/risk", tags=["risk"])
app.include_router(billers_router, prefix=f"{API_PREFIX}/billers", tags=["billers"])
app.include_router(recipients_router, prefix=f"{API_PREFIX}/recipients", tags=["recipients"])
app.include_router(analytics_router, prefix=f"{API_PREFIX}/analytics", tags=["analytics"])
app.include_router(admin_router, prefix=f"{API_PREFIX}/admin", tags=["admin"])
app.include_router(profiles_router, prefix=f"{API_PREFIX}/admin", tags=["admin-profiles"])
app.include_router(anomalies_router, prefix=f"{API_PREFIX}/admin", tags=["admin-anomalies"])
app.include_router(risk_engine_router, prefix=f"{API_PREFIX}/admin", tags=["admin-risk-engine"])
app.include_router(operations_router, prefix=f"{API_PREFIX}/admin", tags=["admin-operations"])
app.include_router(feedback_router, prefix=f"{API_PREFIX}/admin", tags=["admin-feedback"])
app.include_router(rules_router, prefix=f"{API_PREFIX}/admin", tags=["admin-rules"])
app.include_router(security_router, prefix=f"{API_PREFIX}/admin", tags=["admin-security"])
app.include_router(cases_router, prefix=f"{API_PREFIX}/admin", tags=["admin-cases"])
app.include_router(compliance_router, prefix=f"{API_PREFIX}/admin", tags=["admin-compliance"])
app.include_router(system_router, prefix=f"{API_PREFIX}/admin", tags=["admin-system"])
app.include_router(audit_router, prefix=f"{API_PREFIX}/admin", tags=["admin-audit"])


@app.get("/")
def root() -> dict[str, str]:
    return {"message": "SafepayAI Backend Running"}


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
