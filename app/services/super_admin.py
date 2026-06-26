"""Super-admin identity helper.

The "super admin" is the account whose email matches BOOTSTRAP_ADMIN_EMAIL —
the one provisioned at first boot via ensure_admin(). All other admins are
"regular admins": they can manage analysts + compliance but cannot mint new
admins or promote users to admin. Only the super admin can.

This pattern matters because without it, a single compromised admin account
can permanently expand the admin pool — that's lateral privilege escalation
with no recovery path. Centralising admin issuance on a single, env-defined
identity keeps that surface narrow.
"""

from __future__ import annotations

import os
from typing import Optional

from app.models.user import User, UserRole, role_value


def super_admin_email() -> str:
    return os.getenv("BOOTSTRAP_ADMIN_EMAIL", "admin@safepay.app").strip().lower()


def is_super_admin(user: Optional[User]) -> bool:
    if user is None:
        return False
    if role_value(user.role) != UserRole.ADMIN.value:
        return False
    return (user.email or "").strip().lower() == super_admin_email()
