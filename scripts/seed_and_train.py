"""Synthetic Rwandan mobile-money dataset generator, DB seeder, and risk-model trainer.

Why synthetic?  Real subscriber names tied to MoMo/Airtel numbers are protected
PII under Rwanda's Law N° 058/2021 and are not legally obtainable.  For fraud
detection you need *patterns* and *labels*, not real identities — so this script
fabricates believable (but fake) Rwandan users and transactions, injects
realistic fraud patterns, and labels every transaction.

Pipeline (run from the backend/ directory):

    source venv/bin/activate
    python -m scripts.seed_and_train              # full: seed DB + CSV + train
    python -m scripts.seed_and_train --reset      # wipe prior synthetic rows first
    python -m scripts.seed_and_train --no-train    # data only
    python -m scripts.seed_and_train --users 1500  # bigger

The feature vector written to the CSV and used for training is kept BYTE-FOR-BYTE
in sync with app/services/ml_scorer.py:_features() — each feature is computed
from the user's PRE-transaction profile state, exactly as it would be at scoring
time.  The trained model is a StandardScaler + LogisticRegression pipeline saved
to app/risk_scoring/models/risk_v1.joblib; it exposes predict_proba, which is
what MLScorer.predict_probability() calls.
"""

from __future__ import annotations

import argparse
import csv
import os
import random
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

# --- Make `app` importable when run as `python -m scripts.seed_and_train` ---
BACKEND_ROOT = Path(__file__).resolve().parent.parent
import sys

if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.database import Base, SessionLocal, engine  # noqa: E402
# Import every model so create_all + FKs resolve.
from app.models import behavioral_profile as _bp  # noqa: F401,E402
from app.models import biller as _b  # noqa: F401,E402
from app.models import fraud_alert as _fa  # noqa: F401,E402
from app.models import login_event as _le  # noqa: F401,E402
from app.models import money_account as _ma  # noqa: F401,E402
from app.models import otp as _otp  # noqa: F401,E402
from app.models import password_reset as _pr  # noqa: F401,E402
from app.models import session as _s  # noqa: F401,E402
from app.models import transaction as _t  # noqa: F401,E402
from app.models import trusted_device as _td  # noqa: F401,E402
from app.models import wallet as _w  # noqa: F401,E402
from app.models.behavioral_profile import BehavioralProfile  # noqa: E402
from app.models.transaction import (  # noqa: E402
    MoneySource,
    Transaction,
    TransactionKind,
    TransactionStatus,
)
from app.models.user import User, UserRole  # noqa: E402
from app.services.security import hash_password  # noqa: E402
from app.services.transactions import calculate_fee, normalize_phone  # noqa: E402

# ---------------------------------------------------------------------------
# Rwandan name pools (fabricated combinations — believable, not real people)
# ---------------------------------------------------------------------------
KINYA_GIVEN = [
    "Jean", "Claude", "Eric", "Emmanuel", "Aline", "Claudine", "Olivier",
    "Yves", "Sandrine", "Patrick", "Diane", "Fabrice", "Josiane", "Thierry",
    "Chantal", "Innocent", "Honorine", "Pascal", "Solange", "Gilbert",
    "Mukamana", "Niyonsenga", "Uwase", "Ishimwe", "Mugisha", "Cyusa",
    "Keza", "Iradukunda", "Shema", "Gatete", "Umutoni", "Rwema",
]
KINYA_FAMILY = [
    "Habimana", "Niyonzima", "Uwimana", "Nshimiyimana", "Bizimana",
    "Mukamana", "Hakizimana", "Ndayisaba", "Munyaneza", "Tuyishime",
    "Mugabo", "Ingabire", "Manzi", "Gasana", "Rugema", "Karangwa",
    "Nkurunziza", "Murenzi", "Byiringiro", "Sibomana", "Habyarimana",
    "Mukantagara", "Nsengimana", "Twagiramungu", "Ntirenganya",
]
BILLERS = [
    ("REG Electricity", "Meter number"),
    ("WASAC Water", "Account number"),
    ("Canal+ Rwanda", "Decoder number"),
    ("StarTimes", "Smartcard number"),
    ("RRA Tax", "TIN"),
    ("Airtime Top-up", "Phone"),
]

# MoMo number prefixes (post-+250, leading 0 dropped):
#   MTN  : 078x / 079x      Airtel: 072x / 073x
MTN_PREFIXES = ["78", "79"]
AIRTEL_PREFIXES = ["72", "73"]


def _rand_phone(rng: random.Random, source: MoneySource) -> str:
    prefixes = MTN_PREFIXES if source is MoneySource.MTN_MOMO else AIRTEL_PREFIXES
    rest = "".join(rng.choice("0123456789") for _ in range(7))
    return f"+250{rng.choice(prefixes)}{rest}"


def _rand_name(rng: random.Random) -> str:
    return f"{rng.choice(KINYA_FAMILY)} {rng.choice(KINYA_GIVEN)}"


# ---------------------------------------------------------------------------
# Feature vector — MUST stay in sync with ml_scorer._features()
# and app/services/training.py:build_real_rows.
#   [amount, amount_ratio, num_transactions, is_new_recipient,
#    flagged_count, blocked_count, is_night, max_amount_ratio]
# Computed from PRE-transaction profile state.
# ---------------------------------------------------------------------------
def features_from_state(
    *, amount: float, avg_amount: float, num_transactions: int,
    is_new_recipient: bool, flagged_count: int, blocked_count: int,
    hour: int = 12, max_amount: float = 0.0,
) -> list[float]:
    amount_ratio = amount / avg_amount if avg_amount > 0 else 0.0
    is_night = 1.0 if 0 <= hour <= 5 else 0.0
    max_amount_ratio = amount / max_amount if max_amount > 0 else 1.0
    return [
        amount,
        amount_ratio,
        float(num_transactions),
        1.0 if is_new_recipient else 0.0,
        float(flagged_count),
        float(blocked_count),
        is_night,
        max_amount_ratio,
    ]


def reset_synthetic(db, domain: str) -> None:
    """Delete previously-seeded synthetic rows (idempotent re-runs)."""
    seeded = db.query(User).filter(User.email.like(f"%@{domain}")).all()
    ids = [u.id for u in seeded]
    if not ids:
        print("reset: no prior synthetic users found")
        return
    db.query(Transaction).filter(Transaction.sender_id.in_(ids)).delete(
        synchronize_session=False
    )
    db.query(BehavioralProfile).filter(
        BehavioralProfile.user_id.in_(ids)
    ).delete(synchronize_session=False)
    db.query(User).filter(User.id.in_(ids)).delete(synchronize_session=False)
    db.commit()
    print(f"reset: removed {len(ids)} synthetic users + their transactions/profiles")


def generate(
    *,
    n_users: int,
    seed: int,
    domain: str,
    start_days_ago: int,
    fraud_rate: float = 0.02,
) -> tuple[list[User], list[Transaction], list[BehavioralProfile], list[list]]:
    rng = random.Random(seed)
    # Map a single target fraud rate onto the two fraud mechanisms.
    #   victim_prob   = chance a user suffers an account-takeover burst
    #   isolated_prob = chance any normal txn is a one-off anomalous drain
    victim_prob = min(0.6, fraud_rate * 3.5)
    isolated_prob = fraud_rate * 0.6
    now = datetime.now(timezone.utc)
    shared_pw = hash_password("Password123!")  # all synthetic users share one pw

    users: list[User] = []
    transactions: list[Transaction] = []
    profiles: list[BehavioralProfile] = []
    feature_rows: list[list] = []  # for CSV + training

    used_phones: set[str] = set()

    def unique_phone(source: MoneySource) -> str:
        while True:
            p = _rand_phone(rng, source)
            if p not in used_phones:
                used_phones.add(p)
                return p

    fraud_total = 0
    txn_total = 0

    for u_i in range(n_users):
        given = rng.choice(KINYA_GIVEN)
        family = rng.choice(KINYA_FAMILY)
        full_name = f"{family} {given}"
        primary_source = rng.choice([MoneySource.MTN_MOMO, MoneySource.AIRTEL_MONEY])
        user = User(
            id=str(uuid.uuid4()),
            email=f"{given}.{family}.{u_i}@{domain}".lower(),
            phone=unique_phone(primary_source),
            full_name=full_name,
            hashed_password=shared_pw,
            role=UserRole.USER,
            is_active=True,
            is_verified=True,
        )
        users.append(user)

        # This user's regular recipients (3-8 people they send to often)
        regulars = [
            (_rand_name(rng), unique_phone(rng.choice(list(MoneySource))))
            for _ in range(rng.randint(3, 8))
        ]
        # Per-user spending profile (RWF). Log-normal-ish around a personal mean.
        personal_mean = rng.choice([3000, 8000, 15000, 30000, 60000])

        # --- running PRE-transaction profile state (mirrors BehavioralProfile) ---
        st_count = 0
        st_total = 0.0
        st_max = 0.0
        st_recipients: dict[str, int] = {}
        st_hours: dict[str, int] = {}
        st_billers: dict[str, int] = {}
        st_flagged = 0
        st_blocked = 0
        last_at: datetime | None = None

        n_txns = rng.randint(30, 75)
        # Build a chronological timeline of timestamps.
        t = now - timedelta(days=start_days_ago)
        timeline: list[datetime] = []
        for _ in range(n_txns):
            t = t + timedelta(hours=rng.uniform(2, 60))
            if t > now:
                break
            timeline.append(t)

        # Decide if this user suffers an account-takeover fraud burst near the end.
        victim = rng.random() < victim_prob and len(timeline) >= 6
        burst_start = len(timeline) - rng.randint(3, 6) if victim else 10 ** 9

        for idx, ts in enumerate(timeline):
            in_burst = idx >= burst_start
            isolated_fraud = (not in_burst) and rng.random() < isolated_prob
            is_fraud = in_burst or isolated_fraud

            avg_amount = (st_total / st_count) if st_count else 0.0

            # --- choose transaction shape ---
            if is_fraud:
                # Fraud: large amount vs history, brand-new recipient, odd hour.
                mult = rng.uniform(4, 12)
                base = max(avg_amount, personal_mean)
                amount = round(min(5_000_000, base * mult), -2)
                amount = max(amount, 50_000)  # frauds tend to be sizeable drains
                source = rng.choice(list(MoneySource))
                rec_name = _rand_name(rng)
                rec_phone = unique_phone(source)
                kind = TransactionKind.SEND
                dest_label = "Phone"
                # odd-hour timestamp (00:00-04:59), tight spacing in a burst
                ts = ts.replace(hour=rng.randint(0, 4), minute=rng.randint(0, 59))
                if in_burst:
                    ts = ts + timedelta(minutes=idx - burst_start)
            else:
                # Normal: amount near personal mean, usually a known recipient.
                amount = round(
                    max(100, min(5_000_000, rng.lognormvariate(
                        mu=__import__("math").log(personal_mean), sigma=0.5))),
                    -2,
                )
                if rng.random() < 0.20:  # bill payment
                    kind = TransactionKind.BILL
                    biller_name, dest_label = rng.choice(BILLERS)
                    rec_name = biller_name
                    rec_phone = "".join(rng.choice("0123456789") for _ in range(8))
                    source = primary_source
                else:  # send to a regular (mostly) or occasionally someone new
                    kind = TransactionKind.SEND
                    dest_label = "Phone"
                    if regulars and rng.random() < 0.8:
                        rec_name, rec_phone = rng.choice(regulars)
                    else:
                        rec_name = _rand_name(rng)
                        rec_phone = unique_phone(primary_source)
                    source = primary_source if rng.random() < 0.9 else rng.choice(list(MoneySource))

            amount = float(amount)
            digits = normalize_phone(rec_phone)
            is_new_recipient = (kind == TransactionKind.SEND) and (digits not in st_recipients)

            # --- feature row from PRE-transaction state ---
            feats = features_from_state(
                amount=amount,
                avg_amount=avg_amount,
                num_transactions=st_count,
                is_new_recipient=is_new_recipient,
                flagged_count=st_flagged,
                blocked_count=st_blocked,
                hour=ts.hour,
                max_amount=st_max,
            )
            label = 1 if is_fraud else 0
            feature_rows.append(
                feats + [label, user.id, source.value, kind.value, ts.hour]
            )

            # --- persist transaction ---
            amount_dec = Decimal(str(amount)).quantize(Decimal("1.00"))
            fee = calculate_fee(amount_dec)
            total = amount_dec + fee
            if is_fraud:
                # 70% caught/blocked, 30% slipped through completed
                status = (
                    TransactionStatus.BLOCKED if rng.random() < 0.7
                    else TransactionStatus.COMPLETED
                )
            else:
                status = TransactionStatus.COMPLETED
            completed_at = ts if status == TransactionStatus.COMPLETED else None

            txn = Transaction(
                id=str(uuid.uuid4()),
                reference=f"SP-{uuid.uuid4().hex[:8].upper()}",
                sender_id=user.id,
                kind=kind,
                recipient_name=rec_name,
                recipient_phone=rec_phone,
                destination_label=dest_label,
                recipient_user_id=None,
                source=source,
                amount=amount_dec,
                fee=fee,
                total=total,
                note=None,
                status=status,
                risk_score=None,
                risk_level=None,
                created_at=ts,
                updated_at=ts,
                completed_at=completed_at,
            )
            transactions.append(txn)
            txn_total += 1
            if is_fraud:
                fraud_total += 1

            # --- advance running profile state (POST-transaction) ---
            st_count += 1
            st_total += amount
            st_max = max(st_max, amount)
            h = str(ts.astimezone(timezone.utc).hour)
            st_hours[h] = st_hours.get(h, 0) + 1
            if kind == TransactionKind.SEND and digits:
                st_recipients[digits] = st_recipients.get(digits, 0) + 1
            elif kind == TransactionKind.BILL:
                st_billers[rec_name] = st_billers.get(rec_name, 0) + 1
            if is_fraud:
                st_flagged += 1
                if status == TransactionStatus.BLOCKED:
                    st_blocked += 1
            last_at = ts

        # --- final behavioural profile snapshot for this user ---
        if st_count:
            avg = Decimal(str(st_total / st_count)).quantize(Decimal("1.00"))
            profiles.append(
                BehavioralProfile(
                    id=str(uuid.uuid4()),
                    user_id=user.id,
                    num_transactions=st_count,
                    total_amount=Decimal(str(st_total)).quantize(Decimal("1.00")),
                    avg_amount=avg,
                    max_amount=Decimal(str(st_max)).quantize(Decimal("1.00")),
                    common_hours=st_hours,
                    common_recipients=st_recipients,
                    frequent_billers=st_billers,
                    flagged_count=st_flagged,
                    blocked_count=st_blocked,
                    last_transaction_at=last_at,
                )
            )

    print(
        f"generated: {len(users)} users, {txn_total} transactions "
        f"({fraud_total} fraud = {100*fraud_total/max(1,txn_total):.1f}%)"
    )
    return users, transactions, profiles, feature_rows


def persist(db, users, transactions, profiles, batch: int = 2000) -> None:
    print("seeding DB ...")
    db.bulk_save_objects(users)
    db.commit()
    for i in range(0, len(transactions), batch):
        db.bulk_save_objects(transactions[i : i + batch])
        db.commit()
    db.bulk_save_objects(profiles)
    db.commit()
    print(f"seeded: {len(users)} users, {len(transactions)} txns, {len(profiles)} profiles")


CSV_HEADER = [
    "amount", "amount_ratio", "num_transactions", "is_new_recipient",
    "flagged_count", "blocked_count", "is_night", "max_amount_ratio", "label",
    "user_id", "source", "kind", "hour",
]


def write_csv(rows: list[list], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(CSV_HEADER)
        w.writerows(rows)
    print(f"dataset CSV -> {path}  ({len(rows)} rows)")


def train(rows: list[list], model_path: Path) -> None:
    try:
        import numpy as np
        from sklearn.ensemble import GradientBoostingClassifier
        from sklearn.metrics import classification_report, roc_auc_score
        from sklearn.model_selection import train_test_split
        from sklearn.pipeline import make_pipeline
        from sklearn.preprocessing import StandardScaler
        from sklearn.utils.class_weight import compute_sample_weight
        import joblib
    except ImportError as e:
        print(f"train: skipped (missing dep: {e}). pip install scikit-learn joblib")
        return

    N_FEATURES = 8  # must match ml_scorer.N_FEATURES
    X = np.array([r[:N_FEATURES] for r in rows], dtype=float)
    y = np.array([r[N_FEATURES] for r in rows], dtype=int)  # label column
    if y.sum() == 0:
        print("train: no positive (fraud) samples — aborting")
        return

    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    # GradientBoosting outperforms LR on tabular fraud data and is still
    # lightweight (sklearn-only, no GPU, fast inference).
    model = make_pipeline(
        StandardScaler(),
        GradientBoostingClassifier(
            n_estimators=100,
            max_depth=3,
            learning_rate=0.1,
            subsample=0.8,
            random_state=42,
        ),
    )
    sw = compute_sample_weight("balanced", y_tr)
    model.fit(X_tr, y_tr, gradientboostingclassifier__sample_weight=sw)

    proba = model.predict_proba(X_te)[:, 1]
    pred = (proba >= 0.5).astype(int)
    print("\n=== holdout metrics ===")
    print(classification_report(y_te, pred, digits=3, target_names=["legit", "fraud"]))
    print(f"ROC-AUC: {roc_auc_score(y_te, proba):.3f}")

    # Final fit on all data before saving.
    sw_all = compute_sample_weight("balanced", y)
    model.fit(X, y, gradientboostingclassifier__sample_weight=sw_all)

    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, model_path)
    print(f"\nmodel -> {model_path}")
    print("Restart the API (or call POST /api/v1/risk/ml/reload) to activate.")


def main() -> None:
    ap = argparse.ArgumentParser(description="SafepayAI synthetic dataset + trainer")
    ap.add_argument("--users", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--domain", default="seed.safepay", help="email domain marking synthetic users")
    ap.add_argument("--start-days-ago", type=int, default=180)
    ap.add_argument("--fraud-rate", type=float, default=0.02,
                    help="approximate share of fraud transactions (e.g. 0.05)")
    ap.add_argument("--reset", action="store_true", help="delete prior synthetic rows first")
    ap.add_argument("--no-seed", action="store_true", help="skip writing to safepay.db")
    ap.add_argument("--no-train", action="store_true", help="skip model training")
    ap.add_argument("--csv", default="scripts/data/transactions_dataset.csv")
    ap.add_argument("--model-path", default="app/risk_scoring/models/risk_v1.joblib")
    args = ap.parse_args()

    Base.metadata.create_all(bind=engine)

    users, txns, profiles, rows = generate(
        n_users=args.users,
        seed=args.seed,
        domain=args.domain,
        start_days_ago=args.start_days_ago,
        fraud_rate=args.fraud_rate,
    )

    write_csv(rows, BACKEND_ROOT / args.csv)

    if not args.no_seed:
        db = SessionLocal()
        try:
            if args.reset:
                reset_synthetic(db, args.domain)
            persist(db, users, txns, profiles)
        finally:
            db.close()

    if not args.no_train:
        train(rows, BACKEND_ROOT / args.model_path)


if __name__ == "__main__":
    main()
