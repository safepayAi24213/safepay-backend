"""Admin-configurable scoring: thresholds, signal weights, and detection rules.

The risk engine used to hardcode its thresholds and signal weights, so the
/risk-engine and /rules admin pages edited values that never reached scoring.
This module is the bridge: it loads the saved RiskConfig (falling back to the
defaults) and evaluates the DetectionRule expressions, so the dashboard is a
real control panel.

Everything here is best-effort and fail-open: a bad config or a broken rule is
logged and skipped, never allowed to break scoring.
"""

from __future__ import annotations

import ast
import logging
import operator
import re
from datetime import timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.detection_rule import DetectionRule
from app.models.risk_config import RiskConfig
from app.models.transaction import Transaction
from app.models.user import User
from app.schemas.transaction import TransactionCreate
from app.services.anomaly_detectors import Signal

logger = logging.getLogger("safepay.scoring")

# Defaults — mirror the detector/engine constants. Used when no RiskConfig row
# exists, and to backfill any key the saved config omits.
DEFAULT_THRESHOLDS: dict[str, int] = {"low": 0, "medium": 30, "high": 60, "blocked": 90}
DEFAULT_WEIGHTS: dict[str, int] = {
    "blocklist": 100,
    "very_large_amount": 45,
    "large_amount": 20,
    "above_personal_avg": 18,
    "new_recipient": 25,
    "odd_hour": 12,
    "round_amount": 8,
    "high_velocity": 22,
}

# Weight a matched flag-rule contributes; a block-rule forces the blocked band.
_RULE_FLAG_WEIGHT = 35
_RULE_BLOCK_WEIGHT = 100


def load_scoring_config(db: Session) -> tuple[dict[str, int], dict[str, int]]:
    """Return (thresholds, weights), merging the saved RiskConfig over defaults."""
    thresholds = dict(DEFAULT_THRESHOLDS)
    weights = dict(DEFAULT_WEIGHTS)
    try:
        row = db.get(RiskConfig, 1)
        if row:
            if row.thresholds:
                thresholds.update({k: int(v) for k, v in row.thresholds.items()})
            if row.weights:
                weights.update({k: int(v) for k, v in row.weights.items()})
    except Exception as exc:  # noqa: BLE001 — config must never break scoring
        logger.warning("scoring.config load failed: %s", exc)
    return thresholds, weights


# ─── Safe expression evaluator ──────────────────────────────────────────────
# Only the whitelisted node types below are permitted. No names outside the
# provided context, no arbitrary calls, no attribute access except the handful
# of string methods used by rule authors. Anything else raises → rule skipped.

_BINOPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
           ast.Div: operator.truediv, ast.Mod: operator.mod}
_CMPOPS = {
    ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt,
    ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
    ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b,
}
_STR_METHODS = {"startswith", "endswith", "lower", "upper"}


def _eval(node: ast.AST, ctx: dict[str, Any]) -> Any:
    if isinstance(node, ast.Expression):
        return _eval(node.body, ctx)
    if isinstance(node, ast.BoolOp):
        vals = (_eval(v, ctx) for v in node.values)
        return all(vals) if isinstance(node.op, ast.And) else any(vals)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return not _eval(node.operand, ctx)
    if isinstance(node, ast.Compare):
        left = _eval(node.left, ctx)
        for op, comparator in zip(node.ops, node.comparators):
            fn = _CMPOPS.get(type(op))
            if fn is None:
                raise ValueError(f"comparator {type(op).__name__}")
            right = _eval(comparator, ctx)
            if not fn(left, right):
                return False
            left = right
        return True
    if isinstance(node, ast.BinOp):
        fn = _BINOPS.get(type(node.op))
        if fn is None:
            raise ValueError(f"binop {type(node.op).__name__}")
        return fn(_eval(node.left, ctx), _eval(node.right, ctx))
    if isinstance(node, ast.Call):
        # Only method calls on the whitelist, e.g. recipient_phone.startswith('x')
        if not isinstance(node.func, ast.Attribute) or node.func.attr not in _STR_METHODS:
            raise ValueError("disallowed call")
        obj = _eval(node.func.value, ctx)
        args = [_eval(a, ctx) for a in node.args]
        return getattr(obj, node.func.attr)(*args)
    if isinstance(node, ast.Name):
        if node.id in ctx:
            return ctx[node.id]
        raise ValueError(f"unknown name {node.id}")
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple)):
        return [_eval(e, ctx) for e in node.elts]
    raise ValueError(f"unsupported {type(node).__name__}")


def safe_eval(expression: str, ctx: dict[str, Any]) -> bool:
    """Evaluate a rule expression safely. Returns False on any error."""
    try:
        return bool(_eval(ast.parse(expression, mode="eval"), ctx))
    except Exception as exc:  # noqa: BLE001 — a bad rule is skipped, not fatal
        logger.warning("scoring.rule eval failed for %r: %s", expression, exc)
        return False


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s or "")


class RuleOutcome:
    """Result of evaluating the active detection rules against a transaction."""

    __slots__ = ("signals", "allow", "block")

    def __init__(self) -> None:
        self.signals: list[Signal] = []
        self.allow = False  # an allow-rule matched (whitelist)
        self.block = False  # a block-rule matched


def evaluate_rules(db: Session, txn: TransactionCreate, sender: User, now: Any) -> RuleOutcome:
    """Evaluate active DetectionRules against a candidate transaction.

    block-action match  → strong signal (forces the blocked band)
    flag-action match   → moderate signal (raises the score)
    allow-action match  → whitelist flag (caller may suppress soft flags)
    """
    outcome = RuleOutcome()
    try:
        rules = db.execute(
            select(DetectionRule)
            .where(DetectionRule.is_active.is_(True))
            .order_by(DetectionRule.priority.asc())
        ).scalars().all()
    except Exception as exc:  # noqa: BLE001
        logger.warning("scoring.rules query failed: %s", exc)
        return outcome
    if not rules:
        return outcome

    kind = txn.kind.value if hasattr(txn.kind, "value") else str(txn.kind)
    ctx = {
        "amount": float(txn.amount),
        "kind": kind,
        "recipient_phone": _digits(txn.recipient_phone),
        "hour_of_day": now.hour,
        "txn_count_last_hour": _txn_count_last_hour(db, sender, now),
    }

    for rule in rules:
        if not safe_eval(rule.expression, ctx):
            continue
        action = (rule.action or "flag").lower()
        if action == "block":
            outcome.block = True
            outcome.signals.append(Signal(f"rule:{rule.id[:8]}", f"Rule: {rule.name}", _RULE_BLOCK_WEIGHT))
        elif action == "allow":
            outcome.allow = True
        else:  # flag
            outcome.signals.append(Signal(f"rule:{rule.id[:8]}", f"Rule: {rule.name}", _RULE_FLAG_WEIGHT))
    return outcome


def _txn_count_last_hour(db: Session, sender: User, now: Any) -> int:
    try:
        since = now - timedelta(hours=1)
        return int(
            db.execute(
                select(func.count(Transaction.id))
                .where(Transaction.sender_id == sender.id)
                .where(Transaction.created_at >= since)
            ).scalar()
            or 0
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("scoring.velocity count failed: %s", exc)
        return 0


def level_for(score: Decimal, thresholds: dict[str, int]) -> str:
    """Map a 0–100 score to a level name using the supplied thresholds."""
    if score >= thresholds.get("blocked", DEFAULT_THRESHOLDS["blocked"]):
        return "blocked"
    if score >= thresholds.get("high", DEFAULT_THRESHOLDS["high"]):
        return "high"
    if score >= thresholds.get("medium", DEFAULT_THRESHOLDS["medium"]):
        return "medium"
    return "low"
