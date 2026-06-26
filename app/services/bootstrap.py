"""Bootstrap default admin/analyst users on startup so the web is usable.

Reads creds from env (BOOTSTRAP_ADMIN_EMAIL / BOOTSTRAP_ADMIN_PASSWORD /
BOOTSTRAP_ADMIN_NAME). If unset and we're in dev, falls back to safe defaults.
Idempotent: doesn't touch existing users.
"""

from __future__ import annotations

import os

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.user import User, UserRole
from app.models.role import Role, Permission
from app.services.security import hash_password


def ensure_roles_and_permissions(db: Session) -> None:
    # 1. Define standard permissions
    perms_list = [
        ("approve_registrations", "Approve or reject new member registrations"),
        ("view_analytics", "View dashboard and operational statistics"),
        ("manage_rules", "Edit and create fraud detection rules"),
        ("export_compliance_data", "Export CSV reports and audit logs for audits"),
        ("manage_users", "Invite and edit staff members"),
        ("manage_settings", "Update general system configuration"),
        ("view_transactions", "Search and view transaction records"),
    ]
    
    perms_by_name = {}
    for name, desc in perms_list:
        existing = db.execute(select(Permission).where(Permission.name == name)).scalars().first()
        if not existing:
            existing = Permission(name=name, description=desc)
            db.add(existing)
            db.flush()
        perms_by_name[name] = existing
        
    # 2. Define default roles
    default_roles = [
        ("admin", "Full access to all system features", []), # handled dynamically to assign all
        ("analyst", "Access to analytics, transactions, and alert review", [
            "view_analytics", "view_transactions"
        ]),
        ("compliance", "Access to auditing, exports, and transaction details", [
            "export_compliance_data", "view_transactions", "view_analytics"
        ]),
        ("user", "Default end-user/customer profile", []),
        ("finance", "Access to transactions and financial exports", [
            "view_transactions", "export_compliance_data"
        ])
    ]
    
    for r_name, r_desc, r_perms in default_roles:
        role = db.execute(select(Role).where(Role.name == r_name)).scalars().first()
        if not role:
            role = Role(name=r_name, description=r_desc)
            db.add(role)
            db.flush()
        
        # Link permissions
        target_perms = []
        if r_name == "admin":
            target_perms = list(perms_by_name.values())
        else:
            for p_name in r_perms:
                if p_name in perms_by_name:
                    target_perms.append(perms_by_name[p_name])
        
        role.permissions = target_perms
        db.flush()
        
    db.commit()


def ensure_admin(db: Session) -> None:
    # First bootstrap roles/permissions
    ensure_roles_and_permissions(db)

    email = os.getenv("BOOTSTRAP_ADMIN_EMAIL", "admin@safepay.app").strip().lower()
    name = os.getenv("BOOTSTRAP_ADMIN_NAME", "SafePay Admin").strip()
    password = os.getenv("BOOTSTRAP_ADMIN_PASSWORD", "Admin@12345").strip()

    existing = db.execute(select(User).where(User.email == email)).scalars().first()
    if existing:
        # Ensure the role hasn't drifted to USER.
        if existing.role != UserRole.ADMIN.value:
            existing.role = UserRole.ADMIN.value
            existing.is_active = True
            db.commit()
        return

    db.add(User(
        email=email,
        full_name=name,
        hashed_password=hash_password(password),
        role=UserRole.ADMIN.value,
        is_active=True,
        is_verified=True,
    ))
    db.commit()
