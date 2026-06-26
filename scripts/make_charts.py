"""Generate report charts from the synthetic dataset CSV.

Run from backend/ (venv active):
    python -m scripts.make_charts
    python -m scripts.make_charts --csv scripts/data/transactions_dataset.csv

Outputs PNGs to scripts/data/charts/ for use in the project report.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # headless — no display needed
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

BACKEND_ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    ap = argparse.ArgumentParser(description="Charts for the SafepayAI dataset")
    ap.add_argument("--csv", default="scripts/data/transactions_dataset.csv")
    ap.add_argument("--out", default="scripts/data/charts")
    args = ap.parse_args()

    df = pd.read_csv(BACKEND_ROOT / args.csv)
    out = BACKEND_ROOT / args.out
    out.mkdir(parents=True, exist_ok=True)

    legit = df[df.label == 0]
    fraud = df[df.label == 1]
    n = len(df)
    n_fraud = len(fraud)
    print(f"{n} txns | {n_fraud} fraud ({100*n_fraud/n:.1f}%)")

    # 1) Class balance --------------------------------------------------------
    fig, ax = plt.subplots(figsize=(5, 4))
    counts = [len(legit), n_fraud]
    bars = ax.bar(["Legit", "Fraud"], counts, color=["#2a9d8f", "#e76f51"])
    ax.set_title("Class balance (legit vs fraud)")
    ax.set_ylabel("Transactions")
    for b, c in zip(bars, counts):
        ax.text(b.get_x() + b.get_width() / 2, c, f"{c:,}",
                ha="center", va="bottom", fontsize=9)
    fig.tight_layout()
    fig.savefig(out / "01_class_balance.png", dpi=120)
    plt.close(fig)

    # 2) Amount distribution (log scale) -------------------------------------
    fig, ax = plt.subplots(figsize=(7, 4))
    bins = np.logspace(2, np.log10(max(df.amount.max(), 1000)), 40)
    ax.hist(legit.amount, bins=bins, alpha=0.6, label="Legit", color="#2a9d8f")
    ax.hist(fraud.amount, bins=bins, alpha=0.7, label="Fraud", color="#e76f51")
    ax.set_xscale("log")
    ax.set_title("Transaction amount distribution (RWF)")
    ax.set_xlabel("Amount (RWF, log scale)")
    ax.set_ylabel("Count")
    ax.legend()
    fig.tight_layout()
    fig.savefig(out / "02_amount_distribution.png", dpi=120)
    plt.close(fig)

    # 3) Fraud rate by hour of day -------------------------------------------
    by_hour = df.groupby("hour").label.mean() * 100
    fig, ax = plt.subplots(figsize=(8, 4))
    ax.bar(by_hour.index, by_hour.values, color="#e76f51")
    ax.set_title("Fraud rate by hour of day")
    ax.set_xlabel("Hour (UTC)")
    ax.set_ylabel("% of txns that are fraud")
    ax.set_xticks(range(0, 24))
    fig.tight_layout()
    fig.savefig(out / "03_fraud_by_hour.png", dpi=120)
    plt.close(fig)

    # 4) amount_ratio: fraud vs legit ----------------------------------------
    fig, ax = plt.subplots(figsize=(6, 4))
    data = [
        np.clip(legit.amount_ratio.values, 0, 20),
        np.clip(fraud.amount_ratio.values, 0, 20),
    ]
    ax.boxplot(data, labels=["Legit", "Fraud"], showfliers=False)
    ax.set_title("amount_ratio (amount ÷ user avg), clipped at 20")
    ax.set_ylabel("ratio")
    fig.tight_layout()
    fig.savefig(out / "04_amount_ratio.png", dpi=120)
    plt.close(fig)

    # 5) Volume by provider --------------------------------------------------
    prov = df.groupby("source").size()
    fig, ax = plt.subplots(figsize=(5, 4))
    ax.bar(prov.index, prov.values, color=["#264653", "#e9c46a"])
    ax.set_title("Transactions by money provider")
    ax.set_ylabel("Count")
    fig.tight_layout()
    fig.savefig(out / "05_provider_volume.png", dpi=120)
    plt.close(fig)

    # 6) New-recipient share: fraud vs legit ---------------------------------
    share = df.groupby("label").is_new_recipient.mean() * 100
    fig, ax = plt.subplots(figsize=(5, 4))
    ax.bar(["Legit", "Fraud"], [share.get(0, 0), share.get(1, 0)],
           color=["#2a9d8f", "#e76f51"])
    ax.set_title("Share sent to a NEW recipient")
    ax.set_ylabel("% of txns")
    fig.tight_layout()
    fig.savefig(out / "06_new_recipient_share.png", dpi=120)
    plt.close(fig)

    print(f"charts -> {out}")
    for p in sorted(out.glob("*.png")):
        print("  ", p.name)


if __name__ == "__main__":
    main()
