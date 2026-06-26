"""Detection rule management endpoints (web admin / analyst).

CRUD over the `detection_rules` table:
  GET    /api/v1/admin/rules         — list (analyst+admin)
  POST   /api/v1/admin/rules         — create (admin only)
  PATCH  /api/v1/admin/rules/{id}    — update (admin only)
  DELETE /api/v1/admin/rules/{id}    — delete (admin only)

On first GET, if the table is empty, three sample rules are seeded so the UI
has something to operate on. Analysts can then toggle, reprioritise, and
sandbox-test rules from the admin dashboard.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.dependencies import require_role
from app.database import get_db
from app.models.audit_log import AuditAction
from app.models.detection_rule import DetectionRule
from app.models.fraud_alert import FraudAlert
from app.models.user import User, UserRole
from app.services.audit import log_audit

# How long back to measure each rule's recent traffic.
RULE_STATS_WINDOW_DAYS = 30

# Map a configured rule to the live detector signal codes it corresponds to,
# so we can attribute alert matches + outcomes back to the rule.
_CATEGORY_CODES: dict[str, set[str]] = {
    "amount": {"very_large_amount", "large_amount", "above_personal_avg", "round_amount"},
    "velocity": {"high_velocity"},
    "time": {"odd_hour"},
    "location": set(),
    "other": set(),
}


def _rule_codes(rule: DetectionRule) -> set[str]:
    codes = set(_CATEGORY_CODES.get(rule.category, set()))
    text = f"{rule.name} {rule.expression}".lower()
    if "blacklist" in text or "blocklist" in text or "250700" in text:
        codes.add("blocklist")
    if "velocity" in text or "per hour" in text or "minute" in text:
        codes.add("high_velocity")
    if "recipient" in text or "first" in text or "new " in text:
        codes.update({"new_recipient", "unknown_recipient", "name_mismatch"})
    if "hour" in text or "night" in text or "odd" in text:
        codes.add("odd_hour")
    if "large" in text or "amount" in text or "100" in text:
        codes.update({"very_large_amount", "large_amount"})
    return codes

router = APIRouter()

AnalystOrAdmin = require_role(UserRole.ANALYST, UserRole.ADMIN)
AdminOnly = require_role(UserRole.ADMIN)


# ─── Schemas ──────────────────────────────────────────────────────────────


RuleAction = Literal["allow", "flag", "block"]
RuleCategory = Literal["amount", "velocity", "location", "time", "other"]


class RuleDTO(BaseModel):
    id: str
    name: str
    category: str
    expression: str
    action: str
    priority: int
    is_active: bool
    created_by: Optional[str] = None
    created_by_email: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    # Recent-traffic stats (last 30 days)
    match_count: int = 0
    decided_count: int = 0
    false_positive_rate: float = 0.0

    class Config:
        from_attributes = True


class RuleListResponse(BaseModel):
    items: list[RuleDTO]
    total: int


class RuleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    category: RuleCategory = "other"
    expression: str = Field(min_length=1)
    action: RuleAction = "flag"
    priority: int = 100
    is_active: bool = True


class RuleUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=160)
    category: Optional[RuleCategory] = None
    expression: Optional[str] = Field(default=None, min_length=1)
    action: Optional[RuleAction] = None
    priority: Optional[int] = None
    is_active: Optional[bool] = None


# ─── Helpers ──────────────────────────────────────────────────────────────


_SEED_RULES: list[dict] = [
    {
        "name": "Very large send over RWF 100,000",
        "category": "amount",
        "expression": "amount > 100000",
        "action": "flag",
        "priority": 10,
        "is_active": True,
    },
    {
        "name": "High velocity — 5+ txns in 60 minutes",
        "category": "velocity",
        "expression": "txn_count_last_hour >= 5",
        "action": "flag",
        "priority": 20,
        "is_active": True,
    },
    {
        "name": "Blacklisted recipient prefix 250700",
        "category": "other",
        "expression": "recipient_phone.startswith('250700')",
        "action": "block",
        "priority": 5,
        "is_active": True,
    },
]


def _seed_if_empty(db: Session) -> None:
    existing = db.scalar(select(DetectionRule.id))
    if existing is not None:
        return
    for r in _SEED_RULES:
        db.add(DetectionRule(**r))
    db.commit()


def _to_dto(
    rule: DetectionRule,
    email_map: dict[str, str],
    stats: Optional[dict] = None,
) -> RuleDTO:
    s = stats or {}
    return RuleDTO(
        id=rule.id,
        name=rule.name,
        category=rule.category,
        expression=rule.expression,
        action=rule.action,
        priority=rule.priority,
        is_active=rule.is_active,
        created_by=rule.created_by,
        created_by_email=email_map.get(rule.created_by) if rule.created_by else None,
        created_at=rule.created_at,
        updated_at=rule.updated_at,
        match_count=s.get("match_count", 0),
        decided_count=s.get("decided_count", 0),
        false_positive_rate=s.get("fp_rate", 0.0),
    )


def _rule_stats(db: Session, rules: list[DetectionRule]) -> dict[str, dict]:
    """For each rule, count alert matches + false-positive rate over recent traffic."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=RULE_STATS_WINDOW_DAYS)
    alert_rows = db.execute(
        select(FraudAlert.signals, FraudAlert.status).where(FraudAlert.created_at >= cutoff)
    ).all()
    alert_data: list[tuple[set[str], str]] = []
    for signals, st in alert_rows:
        codes = {sig.get("code") for sig in (signals or []) if sig.get("code")}
        status_str = (st.value if hasattr(st, "value") else str(st)).lower()
        alert_data.append((codes, status_str))

    out: dict[str, dict] = {}
    for r in rules:
        codes = _rule_codes(r)
        if not codes:
            out[r.id] = {"match_count": 0, "decided_count": 0, "fp_rate": 0.0}
            continue
        matched = [st for cs, st in alert_data if cs & codes]
        decided = [st for st in matched if st in ("confirmed", "reported")]
        confirmed = sum(1 for st in decided if st == "confirmed")
        fp = round(confirmed / len(decided), 4) if decided else 0.0
        out[r.id] = {"match_count": len(matched), "decided_count": len(decided), "fp_rate": fp}
    return out


def _email_map(db: Session, rules: list[DetectionRule]) -> dict[str, str]:
    ids = {r.created_by for r in rules if r.created_by}
    if not ids:
        return {}
    rows = db.execute(select(User.id, User.email).where(User.id.in_(ids))).all()
    return {uid: email for uid, email in rows}


# ─── Routes ───────────────────────────────────────────────────────────────


@router.get(
    "/rules",
    response_model=RuleListResponse,
    summary="List all detection rules (seeds 3 samples on first call)",
)
def list_rules(
    db: Session = Depends(get_db),
    _: User = Depends(AnalystOrAdmin),
) -> RuleListResponse:
    _seed_if_empty(db)
    rows = db.execute(
        select(DetectionRule).order_by(
            DetectionRule.priority.asc(), DetectionRule.created_at.desc()
        )
    ).scalars().all()
    em = _email_map(db, list(rows))
    stats = _rule_stats(db, list(rows))
    items = [_to_dto(r, em, stats.get(r.id)) for r in rows]
    return RuleListResponse(items=items, total=len(items))


@router.post(
    "/rules",
    response_model=RuleDTO,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new detection rule (admin only)",
)
def create_rule(
    payload: RuleCreate,
    request: Request,
    db: Session = Depends(get_db),
    me: User = Depends(AdminOnly),
) -> RuleDTO:
    rule = DetectionRule(
        name=payload.name,
        category=payload.category,
        expression=payload.expression,
        action=payload.action,
        priority=payload.priority,
        is_active=payload.is_active,
        created_by=me.id,
    )
    db.add(rule)
    db.flush()
    log_audit(
        db,
        request=request,
        actor=me,
        action=AuditAction.RULE_CREATED,
        entity_type="rule",
        entity_id=rule.id,
        after={
            "name": rule.name,
            "category": rule.category,
            "expression": rule.expression,
            "action": rule.action,
            "priority": rule.priority,
            "is_active": rule.is_active,
        },
    )
    db.commit()
    db.refresh(rule)
    return _to_dto(rule, _email_map(db, [rule]))


@router.patch(
    "/rules/{rule_id}",
    response_model=RuleDTO,
    summary="Update an existing detection rule (admin only)",
)
def update_rule(
    rule_id: str,
    payload: RuleUpdate,
    request: Request,
    db: Session = Depends(get_db),
    me: User = Depends(AdminOnly),
) -> RuleDTO:
    rule = db.get(DetectionRule, rule_id)
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found"
        )
    before = {
        "name": rule.name,
        "category": rule.category,
        "expression": rule.expression,
        "action": rule.action,
        "priority": rule.priority,
        "is_active": rule.is_active,
    }
    data = payload.model_dump(exclude_unset=True)
    for k, v in data.items():
        setattr(rule, k, v)
    after = {
        "name": rule.name,
        "category": rule.category,
        "expression": rule.expression,
        "action": rule.action,
        "priority": rule.priority,
        "is_active": rule.is_active,
    }
    # Pick a specific action when only `is_active` flipped — easier to filter on.
    if before["is_active"] != after["is_active"] and len(data) == 1:
        action = AuditAction.RULE_ACTIVATED if after["is_active"] else AuditAction.RULE_DEACTIVATED
    else:
        action = AuditAction.RULE_UPDATED
    log_audit(
        db,
        request=request,
        actor=me,
        action=action,
        entity_type="rule",
        entity_id=rule.id,
        before=before,
        after=after,
    )
    db.commit()
    db.refresh(rule)
    return _to_dto(rule, _email_map(db, [rule]))


@router.delete(
    "/rules/{rule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a detection rule (admin only)",
)
def delete_rule(
    rule_id: str,
    request: Request,
    db: Session = Depends(get_db),
    me: User = Depends(AdminOnly),
) -> None:
    rule = db.get(DetectionRule, rule_id)
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found"
        )
    snapshot = {
        "name": rule.name,
        "category": rule.category,
        "expression": rule.expression,
        "action": rule.action,
        "priority": rule.priority,
        "is_active": rule.is_active,
    }
    log_audit(
        db,
        request=request,
        actor=me,
        action=AuditAction.RULE_DELETED,
        entity_type="rule",
        entity_id=rule.id,
        before=snapshot,
    )
    db.delete(rule)
    db.commit()
    return None
