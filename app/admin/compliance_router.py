"""Compliance & reporting endpoints — mounted under /admin.

Closes two governance gaps:
  * Export Compliance Data — CSV downloads of the audit trail and of fraud
    decisions, for regulators / external audit.
  * Generate Reports — an operational/management summary (JSON + CSV).

Every export/report writes its own audit-log row (DATA_EXPORTED /
REPORT_GENERATED) so the act of exporting is itself auditable.

Access:
  * Exports + CSV report → AdminOrCompliance (governance roles).
  * JSON report summary  → AnyStaff (analyst/admin/compliance) so analysts can
    see operational health too.
"""

from __future__ import annotations

import csv
import io
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.dependencies import require_role
from app.database import get_db
from app.models.audit_log import AuditAction, AuditLog
from app.models.fraud_alert import AlertStatus, FraudAlert
from app.models.transaction import Transaction, TransactionStatus
from app.models.user import User, UserRole
from app.services.audit import log_audit
from app.services.ml_scorer import get_ml_scorer

router = APIRouter()

AdminOrCompliance = require_role(UserRole.ADMIN, UserRole.COMPLIANCE)
AnyStaff = require_role(UserRole.ANALYST, UserRole.ADMIN, UserRole.COMPLIANCE)


def _csv_response(filename: str, header: list[str], rows: list[list]) -> Response:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    for r in rows:
        w.writerow(r)
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


# ── Export: audit trail ─────────────────────────────────────────────────────
@router.get(
    "/compliance/audit-logs.csv",
    summary="Export the audit trail as CSV (compliance/admin)",
)
def export_audit_logs(
    request: Request,
    since: Optional[datetime] = Query(default=None),
    limit: int = Query(default=10000, ge=1, le=100000),
    db: Session = Depends(get_db),
    actor: User = Depends(AdminOrCompliance),
) -> Response:
    q = db.query(AuditLog)
    if since:
        q = q.filter(AuditLog.created_at >= since)
    rows = q.order_by(AuditLog.created_at.desc()).limit(limit).all()

    header = [
        "created_at", "actor_email", "actor_role", "action",
        "entity_type", "entity_id", "ip_address",
    ]
    data = [
        [
            r.created_at.isoformat() if r.created_at else "",
            r.actor_email or "",
            r.actor_role or "",
            r.action.value if hasattr(r.action, "value") else str(r.action),
            r.entity_type or "",
            r.entity_id or "",
            r.ip_address or "",
        ]
        for r in rows
    ]
    log_audit(
        db, request=request, actor=actor, action=AuditAction.DATA_EXPORTED,
        entity_type="audit_logs", extra={"rows": len(data), "format": "csv"},
    )
    db.commit()
    return _csv_response(f"safepay_audit_logs_{_stamp()}.csv", header, data)


# ── Export: fraud decisions ─────────────────────────────────────────────────
@router.get(
    "/compliance/decisions.csv",
    summary="Export fraud decisions (alerts + transaction context) as CSV",
)
def export_decisions(
    request: Request,
    since: Optional[datetime] = Query(default=None),
    limit: int = Query(default=10000, ge=1, le=100000),
    db: Session = Depends(get_db),
    actor: User = Depends(AdminOrCompliance),
) -> Response:
    q = (
        select(FraudAlert, Transaction, User.email)
        .join(Transaction, FraudAlert.transaction_id == Transaction.id, isouter=True)
        .join(User, FraudAlert.user_id == User.id, isouter=True)
    )
    if since:
        q = q.where(FraudAlert.created_at >= since)
    q = q.order_by(FraudAlert.created_at.desc()).limit(limit)
    rows = db.execute(q).all()

    header = [
        "created_at", "alert_id", "user_email", "transaction_ref", "amount",
        "recipient_phone", "level", "score", "confidence", "status",
        "resolved_at", "summary",
    ]
    data = []
    for alert, txn, email in rows:
        data.append([
            alert.created_at.isoformat() if alert.created_at else "",
            alert.id,
            email or "",
            txn.reference if txn else "",
            str(txn.amount) if txn else "",
            txn.recipient_phone if txn else "",
            alert.level.value if hasattr(alert.level, "value") else str(alert.level),
            str(alert.score),
            str(alert.confidence),
            alert.status.value if hasattr(alert.status, "value") else str(alert.status),
            alert.resolved_at.isoformat() if alert.resolved_at else "",
            alert.summary,
        ])
    log_audit(
        db, request=request, actor=actor, action=AuditAction.DATA_EXPORTED,
        entity_type="fraud_decisions", extra={"rows": len(data), "format": "csv"},
    )
    db.commit()
    return _csv_response(f"safepay_decisions_{_stamp()}.csv", header, data)


# ── Reports: operational/management summary ─────────────────────────────────
class ReportSummary(BaseModel):
    period_days: int
    period_from: str
    period_to: str
    generated_at: str
    transactions_total: int
    transactions_completed: int
    transactions_blocked: int
    transactions_pending: int
    amount_total: str
    active_accounts: int
    alerts_total: int
    alerts_pending: int
    alerts_confirmed: int
    alerts_reported: int
    alerts_auto_blocked: int
    fraud_rate_pct: float
    ml_loaded: bool


def _resolve_range(
    days: int, date_from: Optional[date], date_to: Optional[date]
) -> tuple[datetime, datetime, int]:
    """Either a custom from/to range, or the last `days` days."""
    now = datetime.now(timezone.utc)
    if date_from or date_to:
        d_from = date_from or (now.date() - timedelta(days=30))
        d_to = date_to or now.date()
        start = datetime.combine(d_from, datetime.min.time(), tzinfo=timezone.utc)
        end = datetime.combine(d_to, datetime.max.time(), tzinfo=timezone.utc)
        period = max(1, (d_to - d_from).days + 1)
        return start, end, period
    return now - timedelta(days=days), now, days


def _build_summary(
    db: Session, start: datetime, end: datetime, period_days: int,
    status_filter: Optional[str] = None,
    risk_level: Optional[str] = None,
    q: Optional[str] = None,
) -> ReportSummary:
    from sqlalchemy import or_
    now = datetime.now(timezone.utc)

    def tcount(*statuses: TransactionStatus) -> int:
        query = select(func.count(Transaction.id)).where(
            Transaction.created_at >= start, Transaction.created_at <= end
        )
        if status_filter:
            query = query.where(Transaction.status == status_filter)
        elif statuses:
            query = query.where(Transaction.status.in_(list(statuses)))
        if risk_level:
            query = query.where(Transaction.risk_level == risk_level)
        if q:
            like = f"%{q}%"
            query = query.join(User, Transaction.sender_id == User.id, isouter=True).where(or_(
                Transaction.recipient_name.ilike(like),
                Transaction.recipient_phone.ilike(like),
                Transaction.reference.ilike(like),
                User.full_name.ilike(like),
                User.email.ilike(like),
            ))
        return int(db.scalar(query) or 0)

    def acount(status: Optional[AlertStatus] = None) -> int:
        query = select(func.count(FraudAlert.id)).join(
            Transaction, FraudAlert.transaction_id == Transaction.id, isouter=True
        ).where(
            FraudAlert.created_at >= start, FraudAlert.created_at <= end
        )
        if status is not None:
            query = query.where(FraudAlert.status == status)
        if status_filter:
            query = query.where(Transaction.status == status_filter)
        if risk_level:
            query = query.where(Transaction.risk_level == risk_level)
        if q:
            like = f"%{q}%"
            query = query.join(User, Transaction.sender_id == User.id, isouter=True).where(or_(
                Transaction.recipient_name.ilike(like),
                Transaction.recipient_phone.ilike(like),
                Transaction.reference.ilike(like),
                User.full_name.ilike(like),
                User.email.ilike(like),
            ))
        return int(db.scalar(query) or 0)

    total = tcount()
    query_amt = select(func.coalesce(func.sum(Transaction.amount), 0)).where(
        Transaction.created_at >= start, Transaction.created_at <= end
    )
    if status_filter:
        query_amt = query_amt.where(Transaction.status == status_filter)
    if risk_level:
        query_amt = query_amt.where(Transaction.risk_level == risk_level)
    if q:
        like = f"%{q}%"
        query_amt = query_amt.join(User, Transaction.sender_id == User.id, isouter=True).where(or_(
            Transaction.recipient_name.ilike(like),
            Transaction.recipient_phone.ilike(like),
            Transaction.reference.ilike(like),
            User.full_name.ilike(like),
            User.email.ilike(like),
        ))
    amount_total = db.scalar(query_amt) or 0

    query_active = select(func.count(func.distinct(Transaction.sender_id))).where(
        Transaction.created_at >= start, Transaction.created_at <= end
    )
    if status_filter:
        query_active = query_active.where(Transaction.status == status_filter)
    if risk_level:
        query_active = query_active.where(Transaction.risk_level == risk_level)
    if q:
        like = f"%{q}%"
        query_active = query_active.join(User, Transaction.sender_id == User.id, isouter=True).where(or_(
            Transaction.recipient_name.ilike(like),
            Transaction.recipient_phone.ilike(like),
            Transaction.reference.ilike(like),
            User.full_name.ilike(like),
            User.email.ilike(like),
        ))
    active = int(db.scalar(query_active) or 0)

    reported = acount(AlertStatus.REPORTED)
    auto_blocked = acount(AlertStatus.AUTO_BLOCKED)
    fraud_rate = round(100.0 * (reported + auto_blocked) / total, 2) if total else 0.0

    return ReportSummary(
        period_days=period_days,
        period_from=start.date().isoformat(),
        period_to=end.date().isoformat(),
        generated_at=now.isoformat(),
        transactions_total=total,
        transactions_completed=tcount(TransactionStatus.COMPLETED),
        transactions_blocked=tcount(TransactionStatus.BLOCKED),
        transactions_pending=tcount(TransactionStatus.PENDING),
        amount_total=str(amount_total),
        active_accounts=active,
        alerts_total=acount(),
        alerts_pending=acount(AlertStatus.PENDING),
        alerts_confirmed=acount(AlertStatus.CONFIRMED),
        alerts_reported=reported,
        alerts_auto_blocked=auto_blocked,
        fraud_rate_pct=fraud_rate,
        ml_loaded=get_ml_scorer().is_available(),
    )


LOGO_PATH = Path(__file__).resolve().parent.parent / "assets" / "logo.png"

# Risk-level colours used across the PDF.
_RISK_HEX = {
    "low": "#10B981",
    "medium": "#F59E0B",
    "high": "#F97316",
    "blocked": "#EF4444",
}


def _report_detail(
    db: Session, start: datetime, end: datetime,
    status_filter: Optional[str] = None,
    risk_level: Optional[str] = None,
    q: Optional[str] = None,
    limit: int = 120
):
    """Per-transaction detail rows for the period (newest first, capped)."""
    from sqlalchemy import or_
    stmt = (
        select(Transaction, User.full_name)
        .join(User, Transaction.sender_id == User.id, isouter=True)
        .where(Transaction.created_at >= start, Transaction.created_at <= end)
    )
    if status_filter:
        stmt = stmt.where(Transaction.status == status_filter)
    if risk_level:
        stmt = stmt.where(Transaction.risk_level == risk_level)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(
            Transaction.recipient_name.ilike(like),
            Transaction.recipient_phone.ilike(like),
            Transaction.reference.ilike(like),
            User.full_name.ilike(like),
            User.email.ilike(like),
        ))
    rows = db.execute(
        stmt.order_by(Transaction.created_at.desc()).limit(limit)
    ).all()
    out = []
    for i, (t, sender) in enumerate(rows, 1):
        out.append({
            "n": i,
            "ref": t.reference,
            "sender": sender or "—",
            "recipient": t.recipient_name,
            "amount": float(t.amount),
            "source": t.source.value if hasattr(t.source, "value") else str(t.source),
            "risk": (t.risk_level or "—"),
            "status": t.status.value if hasattr(t.status, "value") else str(t.status),
            "date": t.created_at.strftime("%d/%m/%Y") if t.created_at else "—",
        })
    return out


def _risk_breakdown(db: Session, start: datetime, end: datetime) -> dict[str, int]:
    rows = db.execute(
        select(Transaction.risk_level, func.count(Transaction.id))
        .where(Transaction.created_at >= start, Transaction.created_at <= end)
        .group_by(Transaction.risk_level)
    ).all()
    out = {"low": 0, "medium": 0, "high": 0, "blocked": 0}
    for level, cnt in rows:
        key = (level or "").lower()
        if key in out:
            out[key] = int(cnt)
    return out


def _report_pdf(
    s: ReportSummary, detail: list, risk: dict[str, int], generated_by: str
) -> bytes:
    """Branded, multi-section A4 fraud report."""
    from io import BytesIO

    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        HRFlowable, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
    )

    INK = colors.HexColor("#0E1330")
    MUTED = colors.HexColor("#64748B")
    BRAND = colors.HexColor("#1D4ED8")
    HEADER_BG = colors.HexColor("#3B5BA5")
    gen = s.generated_at[:19].replace("T", " ")

    base = getSampleStyleSheet()
    section = ParagraphStyle("section", parent=base["Heading2"], fontSize=12, textColor=INK, spaceAfter=6)
    cell = ParagraphStyle("cell", parent=base["Normal"], fontSize=7.5, leading=9, alignment=TA_LEFT)
    small = ParagraphStyle("small", parent=base["Normal"], fontSize=8, textColor=MUTED)

    def stat(value: str, label: str) -> Paragraph:
        return Paragraph(
            f'<font size=15 color="#0E1330"><b>{value}</b></font><br/>'
            f'<font size=7 color="#64748B">{label.upper()}</font>',
            base["Normal"],
        )

    # ── Page chrome (logo + title + period block + rule + footer) on every page
    def chrome(canvas, doc):
        w, hgt = A4
        canvas.saveState()
        try:
            canvas.drawImage(
                str(LOGO_PATH), 20 * mm, hgt - 30 * mm, width=26 * mm, height=16 * mm,
                preserveAspectRatio=True, mask="auto",
            )
        except Exception:
            pass
        canvas.setFillColor(BRAND)
        canvas.setFont("Helvetica-Bold", 17)
        canvas.drawCentredString(w / 2, hgt - 19 * mm, "SafePayAI")
        canvas.setFillColor(INK)
        canvas.setFont("Helvetica-Bold", 13)
        canvas.drawCentredString(w / 2, hgt - 25 * mm, "Fraud & Risk Report")
        canvas.setFillColor(colors.HexColor("#94A3B8"))
        canvas.setFont("Helvetica-Bold", 8)
        canvas.drawRightString(w - 20 * mm, hgt - 15 * mm, "REPORT PERIOD")
        canvas.setFillColor(INK)
        canvas.setFont("Helvetica-Bold", 11)
        canvas.drawRightString(w - 20 * mm, hgt - 20 * mm, s.period_from)
        canvas.setFillColor(colors.HexColor("#94A3B8"))
        canvas.setFont("Helvetica", 9)
        canvas.drawRightString(w - 20 * mm, hgt - 24 * mm, "—")
        canvas.setFillColor(INK)
        canvas.setFont("Helvetica-Bold", 11)
        canvas.drawRightString(w - 20 * mm, hgt - 29 * mm, s.period_to)
        canvas.setStrokeColor(BRAND)
        canvas.setLineWidth(1.5)
        canvas.line(20 * mm, hgt - 33 * mm, w - 20 * mm, hgt - 33 * mm)
        # footer
        canvas.setFillColor(colors.HexColor("#94A3B8"))
        canvas.setFont("Helvetica", 7)
        canvas.drawString(20 * mm, 12 * mm, f"Generated {gen} UTC · SafePayAI · Adaptive Risk Engine")
        canvas.drawRightString(w - 20 * mm, 12 * mm, f"Page {doc.page}")
        canvas.restoreState()

    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4, title="SafePayAI Fraud Report",
        topMargin=40 * mm, bottomMargin=20 * mm, leftMargin=20 * mm, rightMargin=20 * mm,
    )

    elems = []

    # ── Transaction detail in period
    elems.append(Paragraph("TRANSACTION DETAIL IN PERIOD", section))
    if not detail:
        elems.append(Paragraph("No transactions in this period.", small))
    else:
        head = ["#", "Reference", "Sender", "Recipient", "Amount", "Source", "Risk", "Status", "Date"]
        data = [head]
        for r in detail:
            data.append([
                str(r["n"]),
                r["ref"],
                Paragraph(str(r["sender"]), cell),
                Paragraph(str(r["recipient"]), cell),
                f'{r["amount"]:,.0f}',
                r["source"],
                r["risk"].upper(),
                r["status"].upper(),
                r["date"],
            ])
        det = Table(
            data, repeatRows=1,
            colWidths=[8 * mm, 24 * mm, 22 * mm, 24 * mm, 20 * mm, 18 * mm, 16 * mm, 20 * mm, 18 * mm],
        )
        det_style = [
            ("BACKGROUND", (0, 0), (-1, 0), HEADER_BG),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F1F5F9")]),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#E4E6EF")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]
        for i, r in enumerate(detail, start=1):
            lvl = r["risk"].lower()
            if lvl in _RISK_HEX:
                det_style.append(("TEXTCOLOR", (6, i), (6, i), colors.HexColor(_RISK_HEX[lvl])))
                det_style.append(("FONTNAME", (6, i), (6, i), "Helvetica-Bold"))
        det.setStyle(TableStyle(det_style))
        elems.append(det)
        if len(detail) >= 120:
            elems.append(Spacer(1, 4 * mm))
            elems.append(Paragraph("Showing the most recent 120 transactions in the period.", small))

    # ── Sign-off block (Prepared by / Approved by) + confidential footer line ──
    sign_title = ParagraphStyle("st", parent=base["Normal"], fontSize=10, textColor=BRAND,
                                alignment=TA_CENTER, fontName="Helvetica-Bold")
    sign_line = ParagraphStyle("sl", parent=base["Normal"], fontSize=11, textColor=INK, alignment=TA_CENTER)
    sign_label = ParagraphStyle("slb", parent=base["Normal"], fontSize=9, textColor=MUTED, alignment=TA_CENTER)
    sign_role = ParagraphStyle("sr", parent=base["Normal"], fontSize=11, textColor=INK,
                               alignment=TA_CENTER, fontName="Helvetica-Bold")
    sign_date = ParagraphStyle("sd", parent=base["Normal"], fontSize=9, textColor=MUTED, alignment=TA_LEFT)

    def sign_cell(title: str, role: str) -> list:
        return [
            Paragraph(title, sign_title),
            Spacer(1, 13 * mm),
            Paragraph("_" * 32, sign_line),
            Paragraph("Signature", sign_label),
            Paragraph(role, sign_role),
            Spacer(1, 7 * mm),
            Paragraph("Date: " + "_" * 22, sign_date),
        ]

    signoff = Table(
        [[sign_cell("PREPARED BY", "Administrator"), sign_cell("APPROVED BY", "Manager")]],
        colWidths=[85 * mm, 85 * mm],
    )
    signoff.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#CBD5E1")),
        ("LINEAFTER", (0, 0), (0, 0), 0.6, colors.HexColor("#CBD5E1")),
        ("TOPPADDING", (0, 0), (-1, -1), 8 * mm),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8 * mm),
        ("LEFTPADDING", (0, 0), (-1, -1), 10 * mm),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10 * mm),
    ]))

    conf = ParagraphStyle("conf", parent=base["Normal"], fontSize=8.5, textColor=MUTED, alignment=TA_CENTER)
    year = datetime.now(timezone.utc).year
    confidential = Paragraph(
        f"Generated on: {gen} UTC&nbsp;&nbsp;|&nbsp;&nbsp;Generated by: {generated_by}"
        f"&nbsp;&nbsp;|&nbsp;&nbsp;&copy; {year} SafePayAI &middot; Adaptive Risk Engine. Confidential.",
        conf,
    )

    elems.append(Spacer(1, 12 * mm))
    elems.append(KeepTogether([
        signoff,
        Spacer(1, 4 * mm),
        HRFlowable(width="100%", thickness=1, color=INK, spaceBefore=2, spaceAfter=6),
        confidential,
    ]))

    doc.build(elems, onFirstPage=chrome, onLaterPages=chrome)
    return buf.getvalue()


@router.get(
    "/reports/summary",
    response_model=ReportSummary,
    summary="Operational/management summary report (JSON)",
)
def report_summary(
    days: int = Query(default=30, ge=1, le=365),
    date_from: Optional[date] = Query(default=None),
    date_to: Optional[date] = Query(default=None),
    status: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    _: User = Depends(AnyStaff),
) -> ReportSummary:
    start, end, period = _resolve_range(days, date_from, date_to)
    return _build_summary(db, start, end, period, status, risk_level, q)


@router.get(
    "/reports/summary.pdf",
    summary="Operational/management summary report (PDF download)",
)
def report_summary_pdf(
    request: Request,
    days: int = Query(default=30, ge=1, le=365),
    date_from: Optional[date] = Query(default=None),
    date_to: Optional[date] = Query(default=None),
    status: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    actor: User = Depends(AdminOrCompliance),
) -> Response:
    start, end, period = _resolve_range(days, date_from, date_to)
    s = _build_summary(db, start, end, period, status, risk_level, q)
    detail = _report_detail(db, start, end, status, risk_level, q)
    risk = _risk_breakdown(db, start, end)
    by = f"{actor.full_name} ({actor.email})" if actor.full_name else actor.email
    pdf = _report_pdf(s, detail, risk, by)
    log_audit(
        db, request=request, actor=actor, action=AuditAction.REPORT_GENERATED,
        entity_type="report_summary",
        extra={"from": s.period_from, "to": s.period_to, "format": "pdf"},
    )
    db.commit()
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="safepay_report_{_stamp()}.pdf"'
        },
    )
